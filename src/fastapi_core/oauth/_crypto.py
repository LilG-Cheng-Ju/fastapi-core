"""Cryptographic, token-generation, and PKCE helpers for OAuth 2.1."""

import base64
import hashlib
import re
import secrets

_PKCE_CHALLENGE_RE = re.compile(r"^[A-Za-z0-9_-]{43,128}$")
_PKCE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")


def hash_secret(plaintext: str) -> str:
    """Return the SHA-256 hex digest of an OAuth secret, code, or token."""
    return hashlib.sha256(plaintext.encode("utf-8")).hexdigest()


def generate_prefixed_token(
    prefix: str, *, num_bytes: int = 32, prefix_length: int = 14
) -> tuple[str, str, str]:
    """Generate (plaintext, display_prefix, sha256_hash) with high entropy."""
    plaintext = f"{prefix}{secrets.token_urlsafe(num_bytes)}"
    return plaintext, plaintext[:prefix_length], hash_secret(plaintext)


def compute_pkce_s256(verifier: str) -> str:
    """Compute RFC 7636 S256 code_challenge from code_verifier."""
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def verify_pkce_s256(verifier: str, expected_challenge: str) -> bool:
    """Validate verifier grammar and constant-time S256 match."""
    if not _PKCE_VERIFIER_RE.fullmatch(verifier):
        return False
    return secrets.compare_digest(compute_pkce_s256(verifier), expected_challenge)
