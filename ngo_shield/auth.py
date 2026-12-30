"""Database-backed password authentication for the dashboard."""

import getpass
import hashlib
import hmac
import os
import secrets
import sys
from datetime import datetime, timezone

import psycopg


SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
SALT_BYTES = 16
KEY_BYTES = 64
MIN_PASSWORD_LENGTH = 12
MAX_FAILED_ATTEMPTS = 5
LOCK_MINUTES = 15


def hash_password(password: str) -> str:
    """Return a versioned scrypt hash with a fresh random salt."""
    if not isinstance(password, str):
        raise TypeError("password must be a string")
    salt = secrets.token_bytes(SALT_BYTES)
    derived = hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=SCRYPT_N, r=SCRYPT_R,
        p=SCRYPT_P, dklen=KEY_BYTES,
    )
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${derived.hex()}"


def _verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, n, r, p, salt_hex, expected_hex = encoded.split("$")
        if algorithm != "scrypt":
            raise ValueError("unsupported password hash")
        expected = bytes.fromhex(expected_hex)
        actual = hashlib.scrypt(
            password.encode("utf-8"), salt=bytes.fromhex(salt_hex),
            n=int(n), r=int(r), p=int(p), dklen=len(expected),
        )
    except (ValueError, TypeError):
        actual = hashlib.scrypt(
            password.encode("utf-8"), salt=_DUMMY_SALT, n=SCRYPT_N,
            r=SCRYPT_R, p=SCRYPT_P, dklen=KEY_BYTES,
        )
        return hmac.compare_digest(actual, _DUMMY_DERIVED)
    return hmac.compare_digest(actual, expected)


_DUMMY_SALT = secrets.token_bytes(SALT_BYTES)
_DUMMY_DERIVED = hashlib.scrypt(
    secrets.token_bytes(32), salt=_DUMMY_SALT,
    n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=KEY_BYTES,
)
_DUMMY_HASH = (
    f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${_DUMMY_SALT.hex()}"
    f"${_DUMMY_DERIVED.hex()}"
)


def add_user(database_url: str, username: str, password: str) -> None:
    """Create a user with a salted password hash; never persist the password."""
    if not isinstance(password, str) or len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError("password must be at least 12 characters")
    if not isinstance(username, str) or not username.strip():
        raise ValueError("username must not be empty")

    from .storage import Storage
    Storage(database_url).apply_migrations()
    password_hash = hash_password(password)
    try:
        with psycopg.connect(database_url) as connection:
            connection.execute(
                "INSERT INTO users (username, password_hash) VALUES (%s, %s)",
                (username, password_hash),
            )
    except psycopg.errors.UniqueViolation as error:
        raise ValueError("username already exists") from error


def verify_login(database_url: str, username: str, password: str) -> bool:
    """Verify a login; all rejected cases perform a scrypt comparison and return False."""
    with psycopg.connect(database_url) as connection:
        row = connection.execute(
            """SELECT password_hash, failed_attempts, locked_until
               FROM users WHERE username = %s FOR UPDATE""",
            (username,),
        ).fetchone()

        encoded = row[0] if row else _DUMMY_HASH
        password_matches = _verify_password(password, encoded)
        if row is None:
            return False

        now = datetime.now(timezone.utc)
        failed_attempts, locked_until = row[1], row[2]
        if locked_until is not None and locked_until > now:
            return False
        if locked_until is not None:
            failed_attempts = 0

        if password_matches:
            connection.execute(
                """UPDATE users SET failed_attempts = 0, locked_until = NULL
                   WHERE username = %s""",
                (username,),
            )
            return True

        failed_attempts += 1
        if failed_attempts >= MAX_FAILED_ATTEMPTS:
            connection.execute(
                """UPDATE users
                   SET failed_attempts = %s, locked_until = now() + interval '15 minutes'
                   WHERE username = %s""",
                (failed_attempts, username),
            )
        else:
            connection.execute(
                """UPDATE users SET failed_attempts = %s, locked_until = NULL
                   WHERE username = %s""",
                (failed_attempts, username),
            )
        return False


def main(argv=None) -> int:
    """Add a user interactively without accepting a password in argv."""
    args = list(sys.argv[1:] if argv is None else argv)
    usage = "Usage: python -m ngo_shield.auth add-user NAME"
    if args in (["-h"], ["--help"]):
        print(usage)
        return 0
    if len(args) != 2 or args[0] != "add-user":
        print(usage, file=sys.stderr)
        return 2

    database_url = os.environ.get("DATABASE_URL")
    if not database_url:
        print("DATABASE_URL must be set.", file=sys.stderr)
        return 1

    password = getpass.getpass("Password: ")
    confirmation = getpass.getpass("Confirm password: ")
    if not hmac.compare_digest(password, confirmation):
        print("Passwords did not match.", file=sys.stderr)
        return 1
    try:
        add_user(database_url, args[1], password)
    except ValueError as error:
        print(str(error), file=sys.stderr)
        return 1
    except Exception:
        print("Could not add user.", file=sys.stderr)
        return 1
    print("User created.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
