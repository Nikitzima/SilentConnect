from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import string
import time
from typing import Any, Iterable


ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
ALPHABET_LOWER = string.ascii_lowercase + string.digits

DEFAULT_SERVER_PEPPER = "silentconnect-pepper-secret-v1"
SERVER_PEPPER = os.environ.get("SERVER_PEPPER", DEFAULT_SERVER_PEPPER).encode("utf-8")


def _get_effective_pepper() -> bytes:
    raw = os.environ.get("SERVER_PEPPER", "").encode("utf-8")
    return raw if raw else SERVER_PEPPER


def validate_production_secrets() -> None:
    is_prod = (
        os.environ.get("ENV", "").strip().lower() == "production"
        or os.environ.get("PRODUCTION", "").strip() in ("1", "true", "yes")
    )
    if is_prod:
        raw_pepper = os.environ.get("SERVER_PEPPER", "").strip()
        if not raw_pepper or raw_pepper == DEFAULT_SERVER_PEPPER:
            raise RuntimeError(
                "Production environment detected (ENV=production / PRODUCTION=1), "
                "but default or empty SERVER_PEPPER is configured. "
                "A secure, unique SERVER_PEPPER must be configured in production."
            )


validate_production_secrets()


def now_ts() -> int:
    return int(time.time())


def days_from_now(days: int) -> int:
    return now_ts() + days * 24 * 60 * 60


def to_xui_ms(timestamp_s: int) -> int:
    return timestamp_s * 1000


def hash_secret(value: str) -> str:
    effective_pepper = _get_effective_pepper()
    return hmac.new(effective_pepper, value.encode("utf-8"), hashlib.sha256).hexdigest()


def hash_secret_candidates(value: str) -> tuple[str, ...]:
    primary = hash_secret(value)
    legacy = hmac.new(DEFAULT_SERVER_PEPPER.encode("utf-8"), value.encode("utf-8"), hashlib.sha256).hexdigest()
    return (primary,) if primary == legacy else (primary, legacy)


def hash_token(token: str, *, purpose: str) -> str:
    """Storage-side hash for bearer tokens. Domain-separated by ``purpose``."""
    msg = f"{purpose}\x00{token}".encode("utf-8")
    effective_pepper = _get_effective_pepper()
    return hmac.new(effective_pepper, msg, hashlib.sha256).hexdigest()


def hash_token_candidates(token: str, *, purpose: str) -> tuple[str, ...]:
    primary = hash_token(token, purpose=purpose)
    msg = f"{purpose}\x00{token}".encode("utf-8")
    legacy = hmac.new(DEFAULT_SERVER_PEPPER.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return (primary,) if primary == legacy else (primary, legacy)


def derive_sub_order_token(order_public_id: str, sub_id: str) -> str:
    """Derive a deterministic HMAC bearer token for an order viewed from a personal cabinet."""
    oid = (order_public_id or "").strip()
    sid = (sub_id or "").strip()
    if not oid or not sid:
        return ""
    effective_pepper = _get_effective_pepper()
    msg = f"sub_order_token:{oid}:{sid}".encode("utf-8")
    return hmac.new(effective_pepper, msg, hashlib.sha256).hexdigest()


def derive_sub_order_token_candidates(order_public_id: str, sub_id: str) -> tuple[str, ...]:
    oid = (order_public_id or "").strip()
    sid = (sub_id or "").strip()
    if not oid or not sid:
        return ()
    primary = derive_sub_order_token(oid, sid)
    return (primary,) if primary else ()

def constant_time_equals(a: str | bytes | None, b: str | bytes | None) -> bool:
    if a is None or b is None:
        return False
    if isinstance(a, str):
        a = a.encode("utf-8")
    if isinstance(b, str):
        b = b.encode("utf-8")
    return hmac.compare_digest(a, b)


# ---------------------------------------------------------------------------
# Signed expiring tokens (magic links, order access links)
# ---------------------------------------------------------------------------

def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64d(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def sign_token(payload: dict[str, Any], *, purpose: str, ttl_seconds: int) -> str:
    """Create an opaque, tamper-proof token with an embedded expiry.

    Format: ``<b64(json)>.<b64(hmac)>``. The purpose is mixed into the MAC so a
    token minted for one feature can never be replayed against another.
    """
    if ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be positive")
    body = dict(payload)
    body["exp"] = now_ts() + int(ttl_seconds)
    body["n"] = secrets.token_hex(8)
    raw = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
    effective_pepper = _get_effective_pepper()
    mac = hmac.new(effective_pepper, f"{purpose}\x00".encode("utf-8") + raw, hashlib.sha256).digest()
    return f"{_b64e(raw)}.{_b64e(mac)}"


def verify_token(token: str, *, purpose: str) -> dict[str, Any] | None:
    """Return the payload if the token is authentic and not expired, else None."""
    try:
        raw_b64, mac_b64 = token.split(".", 1)
        raw = _b64d(raw_b64)
        mac = _b64d(mac_b64)
    except Exception:
        return None
    effective_pepper = _get_effective_pepper()
    expected = hmac.new(effective_pepper, f"{purpose}\x00".encode("utf-8") + raw, hashlib.sha256).digest()
    # Stateless tokens (30-minute magic links) never need the public DEFAULT_SERVER_PEPPER:
    # accepting it would let anyone mint a validly-signed token offline.
    if not hmac.compare_digest(mac, expected):
        return None
    try:
        payload = json.loads(raw.decode("utf-8"))
    except Exception:
        return None
    if not isinstance(payload, dict):
        return None
    if int(payload.get("exp") or 0) < now_ts():
        return None
    return payload


# ---------------------------------------------------------------------------
# Random identifiers
# ---------------------------------------------------------------------------

def random_code(prefix: str, groups: tuple[int, ...] = (4, 4, 4)) -> str:
    chunks = []
    for size in groups:
        chunks.append("".join(secrets.choice(ALPHABET) for _ in range(size)))
    return f"{prefix}-" + "-".join(chunks)


def masked_code(code: str) -> str:
    if not code:
        return ""
    if "-" in code:
        prefix = code.split("-", 1)[0]
        return f"{prefix}-..."
    if len(code) <= 4:
        return f"{code[:1]}..."
    return f"{code[:3]}..."


def public_id(prefix: str, size: int = 12) -> str:
    token = "".join(secrets.choice(ALPHABET_LOWER) for _ in range(size))
    return f"{prefix}_{token}"


def order_to_profile_alias(order_pub_id: str, suffix: str = "") -> str:
    """Deterministically convert an order public_id into an anonymous client alias."""
    clean_id = order_pub_id.removeprefix("ord_") if order_pub_id.startswith("ord_") else order_pub_id
    base = f"anon-{clean_id}"
    return f"{base}-{suffix}" if suffix else base


def random_alias(prefix: str = "anon", size: int = 12) -> str:
    token = "".join(secrets.choice(ALPHABET_LOWER) for _ in range(size))
    return f"{prefix}-{token}"


def random_subscription_id(size: int = 16) -> str:
    return "".join(secrets.choice(ALPHABET_LOWER) for _ in range(size))


def random_web_token() -> str:
    """192-bit URL-safe bearer token for order pages."""
    return secrets.token_urlsafe(24)


def normalize_username(username: str | None) -> str:
    return (username or "").strip().lstrip("@").lower()


# ---------------------------------------------------------------------------
# HTTP hardening helpers
# ---------------------------------------------------------------------------

def _parse_networks(raw: str) -> list[ipaddress._BaseNetwork]:
    networks: list[ipaddress._BaseNetwork] = []
    for chunk in (raw or "").split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        try:
            networks.append(ipaddress.ip_network(chunk, strict=False))
        except ValueError:
            continue
    return networks


DEFAULT_TRUSTED_PROXIES = "127.0.0.0/8,::1/128"
TRUSTED_PROXY_NETWORKS = _parse_networks(os.environ.get("TRUSTED_PROXY_CIDRS", DEFAULT_TRUSTED_PROXIES))


def _is_trusted_proxy(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    # Re-read network list if TRUSTED_PROXY_CIDRS dynamically changed in tests
    custom_cidrs = os.environ.get("TRUSTED_PROXY_CIDRS")
    nets = _parse_networks(custom_cidrs) if custom_cidrs else TRUSTED_PROXY_NETWORKS
    return any(addr in net for net in nets)


ENC_PREFIX = "enc:v1:"


def _derive_fernet_key(purpose: str = "awg_slot_key_v1") -> bytes:
    pepper = _get_effective_pepper()
    digest = hmac.new(pepper, purpose.encode("utf-8"), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest)


def encrypt_wg_secret(plaintext: str | None) -> str:
    """Encrypts a WireGuard key at rest using Fernet (AES-128-CBC + HMAC-SHA256).

    Fails closed (raises RuntimeError) if cryptography is unavailable or encryption fails,
    preventing silent plaintext persistence in the database.
    """
    val = (plaintext or "").strip()
    if not val or val.startswith(ENC_PREFIX):
        return val
    try:
        from cryptography.fernet import Fernet
    except ImportError as exc:
        raise RuntimeError(
            "cryptography package is required for encrypt_wg_secret(); refusing fail-open plaintext storage"
        ) from exc
    f = Fernet(_derive_fernet_key())
    token = f.encrypt(val.encode("utf-8")).decode("ascii")
    return f"{ENC_PREFIX}{token}"


def decrypt_wg_secret(stored: str | None) -> str:
    """Decrypts a WireGuard key stored with encrypt_wg_secret (backwards-compatible with plaintext).

    Fails closed (raises ValueError) if an ``enc:v1:`` ciphertext cannot be decrypted,
    preventing raw ciphertext from leaking into client configs.
    """
    val = (stored or "").strip()
    if not val or not val.startswith(ENC_PREFIX):
        return val
    token = val[len(ENC_PREFIX):]
    try:
        from cryptography.fernet import Fernet
    except ImportError as exc:
        raise RuntimeError("cryptography package is required for decrypt_wg_secret()") from exc
    try:
        f = Fernet(_derive_fernet_key())
        return f.decrypt(token.encode("ascii")).decode("utf-8")
    except Exception as exc:
        raise ValueError("Failed to decrypt WireGuard secret (check SERVER_PEPPER)") from exc


EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,180}\.[A-Za-z]{2,24}$")


def is_valid_email(email: str | None) -> bool:
    if not email:
        return False
    clean = email.strip()
    return bool(EMAIL_REGEX.match(clean))


def safe_json_for_script(obj: Any) -> str:
    """Serializes obj to JSON and safely escapes characters that can break HTML <script> tags."""
    raw = json.dumps(obj, ensure_ascii=False)
    return (
        raw.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("'", "\\u0027")
    )


def is_loopback_or_unknown_ip(ip: str | None) -> bool:
    """True when ``ip`` cannot identify an individual visitor.

    Behind xray-dokodemo-door -> Caddy the TCP peer is always 127.0.0.1, so every
    visitor resolves to the same "IP". Such a value must never be used as a
    per-client rate-limit key, otherwise one person throttles everybody.
    """
    value = (ip or "").strip()
    if not value or value == "unknown":
        return True
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return True


def client_ip_from_headers(headers: Any, peer_ip: str | None) -> str:
    """Resolve the real client IP without trusting spoofable headers.

    Rules:
      * If the TCP peer is *not* a trusted proxy, headers are ignored entirely.
      * ``CF-Connecting-IP`` is honoured ONLY when the peer is trusted AND TRUST_CF_HEADERS=1.
      * Otherwise walk ``X-Forwarded-For`` from the right, skipping trusted hops;
        the first untrusted address is the client (RFC 7239 semantics).
    """
    peer = (peer_ip or "").strip() or "unknown"
    if not _is_trusted_proxy(peer):
        return peer

    trust_cf = os.environ.get("TRUST_CF_HEADERS", "").strip().lower() in ("1", "true", "yes")
    if trust_cf and hasattr(headers, "get"):
        cf_ip = str(headers.get("CF-Connecting-IP") or headers.get("cf-connecting-ip") or "").strip()
        if cf_ip:
            try:
                return str(ipaddress.ip_address(cf_ip))
            except ValueError:
                pass

    xff = ""
    if hasattr(headers, "get"):
        xff = str(headers.get("X-Forwarded-For") or headers.get("x-forwarded-for") or "")
    hops = [h.strip() for h in xff.split(",") if h.strip()]
    for hop in reversed(hops):
        try:
            candidate = str(ipaddress.ip_address(hop))
        except ValueError:
            continue
        if not _is_trusted_proxy(candidate):
            return candidate
    return peer


def is_allowed_host(host: str | None, allowed_hosts: Iterable[str]) -> bool:
    """Validate a Host / X-Forwarded-Host value against an allow-list."""
    if not host:
        return False
    hostname = host.strip().lower().split(":", 1)[0]
    if not hostname or "/" in hostname or "\\" in hostname or "@" in hostname:
        return False
    for allowed in allowed_hosts:
        allowed = (allowed or "").strip().lower()
        if not allowed:
            continue
        if allowed.startswith("*."):
            if hostname.endswith(allowed[1:]) or hostname == allowed[2:]:
                return True
        elif hostname == allowed:
            return True
    return False

