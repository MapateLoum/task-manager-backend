import hmac
import secrets
from hashlib import sha256


def generate_reset_code() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


def hash_reset_code(email: str, code: str, secret_key: str) -> str:
    if not secret_key:
        raise ValueError("SECRET_KEY est requis pour protéger le code.")

    message = f"password-reset:{email.casefold()}:{code}".encode("utf-8")
    return hmac.new(
        secret_key.encode("utf-8"),
        message,
        sha256,
    ).hexdigest()


def verify_reset_code(
    email: str,
    code: str,
    secret_key: str,
    expected_hash: str,
) -> bool:
    return hmac.compare_digest(
        hash_reset_code(email, code, secret_key),
        expected_hash,
    )
