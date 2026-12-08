"""Autonomous 24/7 Threat Harvester for MalwareBazaar & ThreatFox Feeds.

Continuously tracks, deduplicates, auto-triages, and enqueues newly identified malware
into the OpenWare batch queue lane. Fully deterministic offline execution supported
via realistic built-in OSINT mock feed fixtures.
"""

from __future__ import annotations

import asyncio
import datetime
import hashlib
import logging
import os
import time
from dataclasses import asdict, dataclass, field
from typing import Any

import httpx

from ..cluster.task_queue import DetonationTask, PriorityTaskQueue, TaskPriority, global_task_queue
from ..db.vault import ThreatVault

logger = logging.getLogger("malvim.harvester")


@dataclass
class HarvestedSample:
    """An OSINT sample record ingested from threat intelligence feeds."""

    sample_sha256: str
    sample_name: str
    file_type: str  # "elf", "pe", "script", "doc"
    source_feed: str  # "MalwareBazaar", "ThreatFox"
    first_seen: str
    tags: list[str] = field(default_factory=list)
    download_url: str = ""
    triage_profile: str = "linux_alpine"  # "linux_mips", "linux_arm", "windows_10", etc.
    status: str = "pending"  # "pending", "detonated", "skipped_duplicate"
    task_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


MOCK_OSINT_FEED_FIXTURES: list[dict[str, Any]] = [
    {
        "sha256": "4b825dc642cb6eb9a060e54b3c57240443bc8a4fec612e37e0087430d44640d0",
        "name": "mirai_sparc_router.mips",
        "file_type": "elf",
        "source": "MalwareBazaar",
        "tags": ["mirai", "mips", "ddos", "botnet"],
        "url": "https://bazaar.abuse.ch/sample/4b825dc642cb6eb9a060e54b3c57240443bc8a4fec612e37e0087430d44640d0/",
        "profile": "linux_mips",
    },
    {
        "sha256": "8f3b21908479321587d60f5e1f0e4b78c93a8c2f4e150918efbc758372651101",
        "name": "redline_stealer_payload.exe",
        "file_type": "pe",
        "source": "ThreatFox",
        "tags": ["redline", "infostealer", "crypto-clipper"],
        "url": "https://threatfox.abuse.ch/ioc/8f3b21908479321587d60f5e1f0e4b78c93a8c2f4e150918efbc758372651101/",
        "profile": "windows_10",
    },
    {
        "sha256": "3e9b1178263158c9735d483b271a9e52c803f29b48e3a2082b9e6e8854210a99",
        "name": "gafgyt_arm_dropper.arm",
        "file_type": "elf",
        "source": "MalwareBazaar",
        "tags": ["gafgyt", "bashlite", "arm", "iot"],
        "url": "https://bazaar.abuse.ch/sample/3e9b1178263158c9735d483b271a9e52c803f29b48e3a2082b9e6e8854210a99/",
        "profile": "linux_arm",
    },
    {
        "sha256": "1298471c08235e89327abce502847192837bcde8472918374829103847291029",
        "name": "xmrig_monero_worker.sh",
        "file_type": "script",
        "source": "ThreatFox",
        "tags": ["cryptominer", "xmrig", "bash", "t1496"],
        "url": "https://threatfox.abuse.ch/ioc/1298471c08235e89327abce502847192837bcde8472918374829103847291029/",
        "profile": "linux_alpine",
    },
]


class ThreatHarvester:
    """Automated threat feed harvester for continuous sandbox detonations."""

    MALWAREBAZAAR_API_URL = "https://mb-api.abuse.ch/api/v1/"
    THREATFOX_API_URL = "https://threatfox-api.abuse.ch/api/v1/"

    def __init__(
        self,
        use_mock_feed: bool = False,
        daily_limit: int = 100,
        vault: ThreatVault | None = None,
    ) -> None:
        self.use_mock_feed = use_mock_feed
        self.daily_limit = daily_limit
        self.vault = vault or ThreatVault.get_instance()
        self.is_active = True
        self.feed_config = {
            "MalwareBazaar": True,
            "ThreatFox": True,
        }
        self.feed_mode: str = "mock" if use_mock_feed else "offline"
        self.last_error: str | None = None
        self.last_poll_at: str | None = None
        self.harvested_samples: list[HarvestedSample] = []
        self._harvested_hashes: set[str] = set()
        self._samples_harvested_today = 0
        self._duplicates_skipped = 0
        self._worker_task: asyncio.Task[None] | None = None

    def toggle_active(self, enabled: bool) -> bool:
        """Enable or pause threat feed ingestion."""
        self.is_active = enabled
        logger.info("Threat Harvester active state set to %s", self.is_active)
        return self.is_active

    def set_feed_config(self, feed_name: str, enabled: bool) -> None:
        """Toggle an individual upstream threat feed."""
        if feed_name in self.feed_config:
            self.feed_config[feed_name] = enabled

    @property
    def samples_harvested_today(self) -> int:
        return self._samples_harvested_today

    @property
    def duplicates_skipped(self) -> int:
        return self._duplicates_skipped

    @staticmethod
    def _infer_profile(file_type: str, tags: list[str], name: str = "") -> tuple[str, str]:
        ft = (file_type or "").lower()
        tag_str = " ".join(tags).lower() + " " + name.lower()
        if ft in ("exe", "dll", "pe32", "pe", "msi") or "windows" in tag_str:
            return "pe", "windows_10"
        if "mips" in tag_str:
            return "elf", "linux_mips"
        if "arm64" in tag_str or "aarch64" in tag_str:
            return "elf", "linux_arm64"
        if "arm" in tag_str:
            return "elf", "linux_arm"
        if ft in ("sh", "bash", "ps1", "py", "script"):
            return "script", "linux_alpine"
        return (ft or "elf"), "linux_alpine"

    def _ingest_candidate(
        self,
        *,
        sha: str,
        name: str,
        file_type: str,
        feed: str,
        tags: list[str],
        url: str,
        profile: str,
        active_queue: PriorityTaskQueue,
    ) -> HarvestedSample | None:
        """Deduplicate and enqueue a single OSINT sample candidate into BATCH lane."""
        clean_sha = sha.strip().lower()
        if not clean_sha:
            return None
        if self.vault and self.vault.get_entry(clean_sha):
            self._duplicates_skipped += 1
            return None
        if clean_sha in self._harvested_hashes:
            self._duplicates_skipped += 1
            return None

        sample = HarvestedSample(
            sample_sha256=clean_sha,
            sample_name=name or f"{clean_sha[:12]}.bin",
            file_type=file_type or "bin",
            source_feed=feed,
            first_seen=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            tags=list(tags or []),
            download_url=url,
            triage_profile=profile,
            status="pending",
        )
        task = DetonationTask(
            task_id=f"harv_{clean_sha[:8]}",
            tenant_id="default",
            sample_hash=clean_sha,
            filename=sample.sample_name,
            profile=profile,
            priority=TaskPriority.BATCH,
            custom_options={"source": "ThreatHarvester", "feed": feed},
        )
        task_id = active_queue.submit_task(task)
        sample.task_id = task_id
        sample.status = "queued_batch"

        self._harvested_hashes.add(clean_sha)
        self.harvested_samples.insert(0, sample)
        self._samples_harvested_today += 1
        return sample

    def _fetch_live_candidates(self) -> tuple[list[dict[str, Any]], bool, list[str]]:
        """Query Abuse.ch MalwareBazaar & ThreatFox live APIs cleanly with short timeouts."""
        candidates: list[dict[str, Any]] = []
        errors: list[str] = []
        any_live_success = False

        with httpx.Client(timeout=5.0) as client:
            if self.feed_config.get("MalwareBazaar", True):
                try:
                    resp = client.post(
                        self.MALWAREBAZAAR_API_URL,
                        data={"query": "get_recent", "selector": "time"},
                    )
                    if resp.status_code == 200:
                        payload = resp.json()
                        if payload.get("query_status") == "ok":
                            any_live_success = True
                            for row in (payload.get("data") or [])[:20]:
                                sha = str(row.get("sha256_hash") or "").strip()
                                name = str(row.get("file_name") or f"{sha[:12]}.bin")
                                tags = [str(t) for t in (row.get("tags") or [])]
                                ftype, prof = self._infer_profile(str(row.get("file_type") or ""), tags, name)
                                candidates.append({
                                    "sha256": sha,
                                    "name": name,
                                    "file_type": ftype,
                                    "source": "MalwareBazaar",
                                    "tags": tags,
                                    "url": f"https://bazaar.abuse.ch/sample/{sha}/" if sha else "",
                                    "profile": prof,
                                })
                        else:
                            errors.append(f"MalwareBazaar: {payload.get('query_status', 'unavailable')}")
                    else:
                        errors.append(f"MalwareBazaar: HTTP {resp.status_code}")
                except Exception as exc:
                    errors.append(f"MalwareBazaar offline: {exc}")

            if self.feed_config.get("ThreatFox", True):
                try:
                    resp = client.post(
                        self.THREATFOX_API_URL,
                        json={"query": "get_iocs", "days": 1},
                    )
                    if resp.status_code == 200:
                        payload = resp.json()
                        if payload.get("query_status") == "ok":
                            any_live_success = True
                            for row in (payload.get("data") or [])[:20]:
                                ioc_val = str(row.get("ioc") or "").strip()
                                sha = str(row.get("sha256_hash") or hashlib.sha256(ioc_val.encode()).hexdigest())
                                malware = str(row.get("malware_printable") or row.get("malware") or "threatfox_ioc")
                                tags = [str(t) for t in (row.get("tags") or [])]
                                ftype, prof = self._infer_profile(str(row.get("ioc_type") or ""), tags, malware)
                                candidates.append({
                                    "sha256": sha,
                                    "name": malware,
                                    "file_type": ftype,
                                    "source": "ThreatFox",
                                    "tags": tags,
                                    "url": f"https://threatfox.abuse.ch/ioc/{row.get('id', '')}/",
                                    "profile": prof,
                                })
                        else:
                            errors.append(f"ThreatFox: {payload.get('query_status', 'unavailable')}")
                    else:
                        errors.append(f"ThreatFox: HTTP {resp.status_code}")
                except Exception as exc:
                    errors.append(f"ThreatFox offline: {exc}")

        return candidates, any_live_success, errors

    def poll_and_enqueue(self, queue: PriorityTaskQueue | None = None) -> list[HarvestedSample]:
        """Poll upstream feeds and enqueue into designated queue."""
        return self.poll_once(target_queue=queue)

    def poll_once(self, target_queue: PriorityTaskQueue | None = None) -> list[HarvestedSample]:
        """Fetch fresh threat samples from enabled feeds and dispatch new ones to batch queue."""
        if not self.is_active:
            return []

        if self._samples_harvested_today >= self.daily_limit:
            logger.info("Threat Harvester reached daily limit (%d)", self.daily_limit)
            return []

        self.last_poll_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
        active_queue = target_queue or global_task_queue
        new_samples: list[HarvestedSample] = []

        if self.use_mock_feed:
            self.feed_mode = "mock"
            self.last_error = None
            raw_items = [
                item for item in MOCK_OSINT_FEED_FIXTURES
                if self.feed_config.get(item["source"], True)
            ]
        else:
            raw_items, any_live_success, errors = self._fetch_live_candidates()
            if any_live_success:
                self.feed_mode = "live"
                self.last_error = "; ".join(errors) if errors else None
            else:
                self.feed_mode = "offline"
                self.last_error = "; ".join(errors) if errors else "Upstream OSINT feeds unreachable or disabled"

        for item in raw_items:
            sample = self._ingest_candidate(
                sha=item["sha256"],
                name=item["name"],
                file_type=item["file_type"],
                feed=item["source"],
                tags=item["tags"],
                url=item["url"],
                profile=item["profile"],
                active_queue=active_queue,
            )
            if sample is not None:
                new_samples.append(sample)
            if self._samples_harvested_today >= self.daily_limit:
                break

        logger.info(
            "Harvester polled (%s): %d new samples enqueued (%d duplicates skipped)",
            self.feed_mode,
            len(new_samples),
            self._duplicates_skipped,
        )
        return new_samples

    def get_status(self) -> dict[str, Any]:
        """Return Harvester operational metrics for cluster dashboard."""
        return {
            "is_active": self.is_active,
            "use_mock_feed": self.use_mock_feed,
            "feed_mode": self.feed_mode,
            "last_error": self.last_error,
            "last_poll_at": self.last_poll_at,
            "daily_limit": self.daily_limit,
            "samples_harvested_today": self._samples_harvested_today,
            "duplicates_skipped": self._duplicates_skipped,
            "total_tracked": len(self.harvested_samples),
            "feed_config": self.feed_config,
            "recent_samples": [s.to_dict() for s in self.harvested_samples[:10]],
        }

    def list_samples(self, limit: int = 50) -> list[dict[str, Any]]:
        """Return chronological list of harvested samples."""
        return [s.to_dict() for s in self.harvested_samples[:limit]]


# Default global threat harvester instance (live/offline by default; opt-in mock via env var)
global_threat_harvester = ThreatHarvester(
    use_mock_feed=os.environ.get("MALVIM_MOCK_OSINT_FEED", "0") == "1",
    daily_limit=100,
)
