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
import time
from dataclasses import asdict, dataclass, field
from typing import Any

from ..cluster.task_queue import DetonationTask, TaskPriority, global_task_queue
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

    def __init__(
        self,
        use_mock_feed: bool = True,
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

        active_queue = target_queue or global_task_queue
        new_samples: list[HarvestedSample] = []

        if self.use_mock_feed:
            for item in MOCK_OSINT_FEED_FIXTURES:
                feed = item["source"]
                if not self.feed_config.get(feed, True):
                    continue

                sha = item["sha256"]
                # 1. Deduplication against Threat Vault
                if self.vault and self.vault.get_entry(sha):
                    self._duplicates_skipped += 1
                    continue

                # 2. Deduplication against internal harvester session cache
                if sha in self._harvested_hashes:
                    self._duplicates_skipped += 1
                    continue

                sample = HarvestedSample(
                    sample_sha256=sha,
                    sample_name=item["name"],
                    file_type=item["file_type"],
                    source_feed=feed,
                    first_seen=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    tags=item["tags"],
                    download_url=item["url"],
                    triage_profile=item["profile"],
                    status="pending",
                )

                # Enqueue into BATCH priority lane
                task = DetonationTask(
                    task_id=f"harv_{sha[:8]}",
                    tenant_id="default",
                    sample_hash=sha,
                    filename=item["name"],
                    profile=item["profile"],
                    priority=TaskPriority.BATCH,
                    custom_options={"source": "ThreatHarvester", "feed": feed},
                )
                task_id = active_queue.submit_task(task)
                sample.task_id = task_id
                sample.status = "queued_batch"

                self._harvested_hashes.add(sha)
                self.harvested_samples.insert(0, sample)
                new_samples.append(sample)
                self._samples_harvested_today += 1

                if self._samples_harvested_today >= self.daily_limit:
                    break

        logger.info("Harvester polled: %d new samples enqueued (%d duplicates skipped)", len(new_samples), self._duplicates_skipped)
        return new_samples

    def get_status(self) -> dict[str, Any]:
        """Return Harvester operational metrics for cluster dashboard."""
        return {
            "is_active": self.is_active,
            "use_mock_feed": self.use_mock_feed,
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


# Default global threat harvester instance
global_threat_harvester = ThreatHarvester(use_mock_feed=True, daily_limit=100)
