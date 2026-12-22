"""
`safeclick-ext keygen` and `safeclick-ext sign`: Ed25519 release signing.

This is the ONLY module of the SDK that uses `cryptography`, and only inside its functions: importing it loads nothing
from `cryptography`, and SafeClick never imports it (SafeClick's static tests prove both). `cryptography` comes with
the dev extra: `pip install "safeclick-sdk[dev]"`.

Formats (what SafeClick's console installer reads):
  * public key: standard base64 of the raw 32-byte Ed25519 public key (44 characters). Paste it into the console's
    trusted signing keys.
  * private key: an unencrypted PKCS#8 PEM file. Store its whole text as the GitHub secret
    SAFECLICK_RELEASE_SIGNING_KEY, then delete the file.
  * signature: `release.json.sig` holds standard base64 of the raw 64-byte signature over the exact bytes of
    `release.json`.

The private key is never printed, logged or put in an error message.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
from pathlib import Path

SECRET_NAME = "SAFECLICK_RELEASE_SIGNING_KEY"
PUBLIC_KEY_BYTES = 32
SIGNATURE_BYTES = 64
MAX_KEY_FILE = 4096


class SigningError(Exception):
    """A signing problem. Its message never contains key material."""


def _crypto():
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    except ImportError:
        raise SigningError('signing needs the dev extra (cryptography): install "safeclick-sdk[dev]"') from None
    return serialization, Ed25519PrivateKey, Ed25519PublicKey


def public_key_text(private_key) -> str:
    serialization, _, _ = _crypto()
    raw = private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode("ascii")


def fingerprint(public_key_b64: str) -> str:
    """SHA-256 of the raw public key, as the console shows it."""
    return hashlib.sha256(base64.b64decode(public_key_b64)).hexdigest()


def keygen(path: str | Path) -> str:
    """Write a new private key to `path` (refuses to overwrite; owner-only permissions where the system has them) and
    return the public key text."""
    serialization, Ed25519PrivateKey, _ = _crypto()
    path = Path(path)
    private = Ed25519PrivateKey.generate()
    pem = private.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    try:
        descriptor = os.open(str(path), flags, 0o600)
    except FileExistsError:
        raise SigningError(f"{path} already exists; not overwritten") from None
    except OSError as error:
        raise SigningError(f"{path} can't be created ({error.strerror})") from None
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(pem)
    return public_key_text(private)


def load_private_key(*, key_file: str | Path | None = None, env: str | None = None):
    """The Ed25519 private key from a PEM file or from an environment variable holding the PEM text."""
    serialization, Ed25519PrivateKey, _ = _crypto()
    if (key_file is None) == (env is None):
        raise SigningError("give exactly one of --key-file or --key-env")
    if key_file is not None:
        path = Path(key_file)
        try:
            if path.stat().st_size > MAX_KEY_FILE:
                raise SigningError(f"{path} is too large to be a key file")
            data = path.read_bytes()
        except OSError as error:
            raise SigningError(f"{path} can't be read ({error.strerror})") from None
    else:
        text = os.environ.get(env, "")
        if not text.strip():
            raise SigningError(f"the environment variable {env} is empty or not set")
        data = text.encode("utf-8")
    try:
        key = serialization.load_pem_private_key(data.strip() + b"\n", password=None)
    except (ValueError, TypeError):
        raise SigningError("the key is not an unencrypted PEM private key") from None
    except Exception:  # noqa: BLE001 — never let a library message carry key material
        raise SigningError("the key can't be read") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise SigningError("the key is not an Ed25519 key")
    return key


def sign_bytes(message: bytes, private_key) -> bytes:
    """The `release.json.sig` contents for `message`: standard base64 of the raw 64-byte Ed25519 signature."""
    return base64.b64encode(private_key.sign(message))


def sign_release(release_json: Path, private_key) -> Path:
    """Write `release.json.sig` next to `release.json` and return its path."""
    message = release_json.read_bytes()
    signature = sign_bytes(message, private_key)
    target = release_json.with_name("release.json.sig")
    target.write_bytes(signature)
    if not verify(public_key_text(private_key), signature, message):
        target.unlink()
        raise SigningError("the new signature does not verify; nothing written")
    return target


def verify(public_key_b64: str, signature_file: bytes, message: bytes) -> bool:
    """True only when `signature_file` (base64) is a valid signature of exactly `message` by that public key
    (the same check as SafeClick's installer)."""
    _, _, Ed25519PublicKey = _crypto()
    from cryptography.exceptions import InvalidSignature

    try:
        raw_key = base64.b64decode((public_key_b64 or "").strip().encode("ascii"), validate=True)
        raw_signature = base64.b64decode(signature_file.strip(), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        raise SigningError("the public key and the signature must be base64") from None
    if len(raw_key) != PUBLIC_KEY_BYTES or len(raw_signature) != SIGNATURE_BYTES:
        raise SigningError("an Ed25519 public key is 32 bytes and a signature 64 bytes")
    try:
        Ed25519PublicKey.from_public_bytes(raw_key).verify(raw_signature, message)
    except InvalidSignature:
        return False
    return True
