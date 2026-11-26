"""Device check-in credentials: random bearer secrets with SHA-256 verifiers."""

import hashlib
import secrets


def new_credential() -> tuple[str, str]:
    secret = secrets.token_urlsafe(32)
    return secret, credential_hash(secret)


def credential_hash(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()
