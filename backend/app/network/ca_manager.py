"""MalVim In-Guest Root Certificate Authority & On-The-Fly Leaf Certificate Minter.

Generates and manages the internal 2048-bit RSA MalVim Root CA and dynamically
mints SNI-matched TLS leaf certificates with Subject Alternative Names (SAN)
to enable transparent in-flight TLS termination and cleartext C2 inspection.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import ipaddress
import logging
import os
import re
import ssl
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

logger = logging.getLogger("malvim.network.ca_manager")


def extract_sni_from_client_hello(data: bytes) -> str | None:
    """Parse Server Name Indication (SNI) extension from raw TLS ClientHello bytes."""
    if len(data) < 44 or data[0] != 0x16:  # 0x16 = Handshake record
        return None
    try:
        pos = 5
        if data[pos] != 0x01:  # 0x01 = ClientHello
            return None
        # Handshake header: 4 bytes (type:1, len:3) + client version (2) + random (32) = 38 bytes
        pos += 4 + 34
        if pos >= len(data):
            return None
        session_id_len = data[pos]
        pos += 1 + session_id_len
        if pos + 2 > len(data):
            return None
        cipher_suites_len = int.from_bytes(data[pos : pos + 2], "big")
        pos += 2 + cipher_suites_len
        if pos + 1 > len(data):
            return None
        comp_methods_len = data[pos]
        pos += 1 + comp_methods_len
        if pos + 2 > len(data):
            return None
        extensions_len = int.from_bytes(data[pos : pos + 2], "big")
        pos += 2
        ext_end = min(pos + extensions_len, len(data))
        while pos + 4 <= ext_end:
            ext_type = int.from_bytes(data[pos : pos + 2], "big")
            ext_len = int.from_bytes(data[pos + 2 : pos + 4], "big")
            pos += 4
            if ext_type == 0x0000:  # server_name extension
                if pos + 2 <= ext_end:
                    name_list_pos = pos + 2
                    if name_list_pos + 3 <= ext_end:
                        name_type = data[name_list_pos]
                        name_len = int.from_bytes(data[name_list_pos + 1 : name_list_pos + 3], "big")
                        if name_type == 0x00 and name_list_pos + 3 + name_len <= ext_end:
                            return data[name_list_pos + 3 : name_list_pos + 3 + name_len].decode("ascii", errors="replace")
            pos += ext_len
    except Exception:
        pass
    return None


class CaManager:
    """Manages MalVim Root CA and mints domain-matched leaf certificates."""

    def __init__(
        self,
        ca_dir: Path | str | None = None,
        default_domain: str = "malvim.local",
        keylog_path: Path | str | None = None,
    ) -> None:
        self.ca_dir = Path(ca_dir) if ca_dir else Path("/tmp/malvim/ca")
        self.default_domain = default_domain
        self.keylog_path = Path(keylog_path) if keylog_path else None
        self.certs_dir = self.ca_dir / "certs"
        self.ca_cert_path = self.ca_dir / "ca.crt"
        self.ca_key_path = self.ca_dir / "ca.key"

        self.ca_dir.mkdir(parents=True, exist_ok=True)
        self.certs_dir.mkdir(parents=True, exist_ok=True)

        self._context_cache: dict[str, ssl.SSLContext] = {}

        # 1. Initialize or load internal Root CA
        self.ca_cert, self.ca_key = self._ensure_root_ca()

        # 2. Shared leaf private key for microsecond minting performance
        self._leaf_private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )
        self._leaf_key_bytes = self._leaf_private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        self._leaf_key_path = self.certs_dir / "leaf.key"
        self._leaf_key_path.write_bytes(self._leaf_key_bytes)

    def _ensure_root_ca(self) -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
        """Load existing Root CA from disk or generate a new self-signed 2048-bit Root CA."""
        if self.ca_cert_path.exists() and self.ca_key_path.exists():
            try:
                cert = x509.load_pem_x509_certificate(self.ca_cert_path.read_bytes())
                key = serialization.load_pem_private_key(
                    self.ca_key_path.read_bytes(),
                    password=None,
                )
                if isinstance(key, rsa.RSAPrivateKey):
                    logger.info("Loaded existing MalVim Root CA from %s", self.ca_cert_path)
                    return cert, key
            except Exception as err:
                logger.warning("Error loading existing CA; regenerating: %s", err)

        logger.info("Generating new self-signed MalVim Root CA at %s", self.ca_dir)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

        subject = issuer = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "MalVim Root CA"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "MalVim Security"),
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        ])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                critical=False,
            )
            .sign(key, hashes.SHA256())
        )

        cert_bytes = cert.public_bytes(serialization.Encoding.PEM)
        key_bytes = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

        self.ca_cert_path.write_bytes(cert_bytes)
        self.ca_key_path.write_bytes(key_bytes)

        return cert, key

    def set_keylog_path(self, keylog_path: Path | str | None) -> None:
        """Dynamically attach or update SSLKEYLOGFILE destination for Wireshark inspection."""
        self.keylog_path = Path(keylog_path) if keylog_path else None
        if self.keylog_path:
            self.keylog_path.parent.mkdir(parents=True, exist_ok=True)
            for ctx in self._context_cache.values():
                try:
                    ctx.keylog_filename = str(self.keylog_path)
                except Exception:
                    pass

    def mint_leaf_certificate(self, domain: str) -> ssl.SSLContext:
        """Mint on-the-fly leaf certificate for domain and return cached SSLContext."""
        domain_clean = (domain or self.default_domain).strip().lower().rstrip(".")
        if ":" in domain_clean:
            domain_clean = domain_clean.split(":")[0]
        if not domain_clean:
            domain_clean = self.default_domain

        if domain_clean in self._context_cache:
            ctx = self._context_cache[domain_clean]
            if self.keylog_path and getattr(ctx, "keylog_filename", None) != str(self.keylog_path):
                try:
                    ctx.keylog_filename = str(self.keylog_path)
                except Exception:
                    pass
            return ctx

        safe_filename = re.sub(r"[^a-zA-Z0-9_.-]", "_", domain_clean)
        cert_path = self.certs_dir / f"{safe_filename}.crt"

        subject = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, domain_clean),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "MalVim Intercepted"),
        ])
        now = datetime.datetime.now(datetime.timezone.utc)

        # Subject Alternative Name handling (IP address vs DNS name)
        san_items: list[x509.GeneralName] = []
        try:
            ip_obj = ipaddress.ip_address(domain_clean)
            san_items.append(x509.IPAddress(ip_obj))
        except ValueError:
            san_items.append(x509.DNSName(domain_clean))
            if domain_clean == self.default_domain:
                san_items.append(x509.IPAddress(ipaddress.ip_address("192.168.100.2")))
                san_items.append(x509.IPAddress(ipaddress.ip_address("127.0.0.1")))

        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self.ca_cert.subject)
            .public_key(self._leaf_private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName(san_items), critical=False)
            .add_extension(
                x509.ExtendedKeyUsage([
                    ExtendedKeyUsageOID.SERVER_AUTH,
                    ExtendedKeyUsageOID.CLIENT_AUTH,
                ]),
                critical=False,
            )
            .sign(self.ca_key, hashes.SHA256())
        )

        cert_bytes = cert.public_bytes(serialization.Encoding.PEM)
        ca_bytes = self.ca_cert.public_bytes(serialization.Encoding.PEM)
        cert_path.write_bytes(cert_bytes + b"\n" + ca_bytes)

        # Construct SSLContext loaded with leaf cert and key
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(cert_path), str(self._leaf_key_path))
        if self.keylog_path:
            try:
                self.keylog_path.parent.mkdir(parents=True, exist_ok=True)
                ctx.keylog_filename = str(self.keylog_path)
            except Exception as kerr:
                logger.debug("Failed configuring keylog_filename: %s", kerr)

        self._context_cache[domain_clean] = ctx
        return ctx

    def get_default_server_context(self) -> ssl.SSLContext:
        """Create initial server SSL context configured with dynamic SNI leaf minter callback."""
        base_ctx = self.mint_leaf_certificate(self.default_domain)
        if self.keylog_path:
            try:
                self.keylog_path.parent.mkdir(parents=True, exist_ok=True)
                base_ctx.keylog_filename = str(self.keylog_path)
            except Exception as kerr:
                logger.debug("Failed configuring keylog_filename: %s", kerr)

        def sni_callback(ssl_obj: ssl.SSLObject, server_name: str | None, initial_ctx: ssl.SSLContext) -> None:
            target_sni = server_name or self.default_domain
            leaf_ctx = self.mint_leaf_certificate(target_sni)
            ssl_obj.context = leaf_ctx
            # Store SNI on SSL object for request handler inspection
            setattr(ssl_obj, "_malvim_sni", target_sni)
            return None

        base_ctx.sni_callback = sni_callback
        return base_ctx

    def get_ca_spki_pin(self) -> str:
        """Compute base64-encoded SHA-256 SubjectPublicKeyInfo pin of the MalVim Root CA."""
        spki_der = self.ca_cert.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return base64.b64encode(hashlib.sha256(spki_der).digest()).decode("ascii")

    def sync_guest_ca_cert(self, dest_path: Path | str | None = None) -> Path:
        """Sync ONLY the public Root CA certificate (never ca.key) into guest share with 0644 perms."""
        target = Path(dest_path) if dest_path else (Path(__file__).resolve().parents[3] / "guest" / "ca.crt")
        target.parent.mkdir(parents=True, exist_ok=True)
        cert_bytes = self.ca_cert_path.read_bytes()
        if not target.exists() or target.read_bytes() != cert_bytes:
            tmp_target = target.with_suffix(".crt.tmp")
            tmp_target.write_bytes(cert_bytes)
            os.chmod(tmp_target, 0o644)
            tmp_target.replace(target)
        else:
            os.chmod(target, 0o644)
        return target


_GLOBAL_CA_MANAGER: CaManager | None = None


def get_ca_manager(ca_dir: Path | str | None = None) -> CaManager:
    """Singleton accessor for CaManager."""
    global _GLOBAL_CA_MANAGER
    if _GLOBAL_CA_MANAGER is None:
        _GLOBAL_CA_MANAGER = CaManager(ca_dir=ca_dir)
    return _GLOBAL_CA_MANAGER
