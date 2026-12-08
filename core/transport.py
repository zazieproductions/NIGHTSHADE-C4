"""
Nightshade Transport — one authenticated envelope shared by the Python C2 server
and the PowerShell implants.

Why this module exists (see finding F-15 in README.md)
-----------------------------------------------------
The v3 transport was internally inconsistent:

    implant  -> XOR with the base64 of the campaign passphrase  (unauthenticated)
    server   -> AES-256-GCM                                     (authenticated)

The two sides therefore could not read each other, and the XOR layer *lowered*
indistinguishability: it measured 5.57 bits/byte against 5.99 for plain gzip,
because repeating a short ASCII key over the payload re-introduces structure
that compression had removed. Against a serial decoder that is a free
repeating-key attack.

This module defines exactly one envelope, implemented twice (here and in the
`_crypto_block()` PowerShell snippet that is injected into every implant), and
verified against known-answer vectors in `tests/test_crypto_transport.py`.

Envelope  (all integers big-endian)
-----------------------------------
    magic       4   b"NSC4"           protocol tag, lets the server reject junk
    version     1   0x04              bumped independently of the package
    nonce      16   os.urandom        doubles as the CBC IV; never reused
    ciphertext  n   AES-256-CBC/PKCS7
    tag        32   HMAC-SHA256       over (magic ‖ version ‖ nonce ‖ ciphertext)

Wire form: base64(magic ‖ version ‖ nonce ‖ ciphertext ‖ tag) — 53 B of overhead
before base64 expansion.

A 16-byte nonce is used because it is simultaneously the GCM-conventional size
and the AES block size, so it can serve directly as the CBC IV. An IV only has
to be unique and unpredictable, never secret — and it is covered by the MAC, so
tampering cannot go unnoticed.

Why AES-CBC + HMAC rather than AES-GCM
--------------------------------------
The targets are Windows hosts running Windows PowerShell 5.1 (.NET Framework
4.x). `[System.Security.Cryptography.AesGcm]` does not exist there, and
`CipherMode.GCM` is not a valid enum value. The portable, dependency-free choice
is AES-CBC with a separate HMAC — the classic encrypt-then-MAC construction.
It is never downgradeable: the server routes by `magic`, so a legacy-format
body is rejected (`LegacyEnvelopeError`) rather than decrypted.

Key schedule
------------
    enc_key = HKDF-SHA256(ikm=passphrase, salt=b"nightshade_v3_salt",
                          info=b"nightshade-c2-enc-v3", 32)
    mac_key = HKDF-SHA256(ikm=passphrase, salt=b"nightshade_v3_salt",
                          info=b"nightshade-c2-mac-v3", 32)

Distinct `info` strings give independent subkeys, so the MAC key is never the
encryption key. The exact HKDF (RFC 5869) expansion is verified against
pycryptodome's implementation in the test suite and is what the PowerShell
snippet reproduces.
"""
from __future__ import annotations

import base64
import binascii
import hmac
import hashlib
import os
from typing import Optional, Tuple

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

MAGIC = b"NSC4"
VERSION = 0x04

NONCE_LEN = 16
TAG_LEN = 32
KEY_LEN = 32
HEADER_LEN = len(MAGIC) + 1 + NONCE_LEN          # 21
OVERHEAD = HEADER_LEN + TAG_LEN                   # 53
BLOCK = 16

KDF_SALT = b"nightshade_v3_salt"
KDF_INFO_ENC = b"nightshade-c2-enc-v3"
KDF_INFO_MAC = b"nightshade-c2-mac-v3"


class TransportError(Exception):
    """Base class for envelope failures."""


class LegacyEnvelopeError(TransportError):
    """Body is not an NSC4 envelope (e.g. the old XOR or GCM framing).

    Raised explicitly rather than returning None so the caller can tell
    "attacker sent junk" apart from "we failed to decrypt our own implant",
    which is what made finding F-15 invisible for so long.
    """


class AuthenticationError(TransportError):
    """MAC did not verify — tampering, truncation, or the wrong campaign key."""


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = KEY_LEN) -> bytes:
    """RFC 5869 HKDF-SHA256. Matches pycryptodome's HKDF(context=info)."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()      # Extract
    okm, block, counter = b"", b"", 1
    while len(okm) < length:                                 # Expand
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        okm += block
        counter += 1
    return okm[:length]


class NightshadeTransport:
    """Authenticated envelope for C2 traffic.

    >>> t = NightshadeTransport("campaign-passphrase")
    >>> t.decrypt(t.encrypt('{"type":"noop"}'))
    '{"type":"noop"}'
    """

    def __init__(self, passphrase: str):
        if not passphrase:
            raise ValueError("passphrase must not be empty")
        self._passphrase = passphrase
        ikm = passphrase.encode("utf-8")
        self._enc_key = hkdf_sha256(ikm, KDF_SALT, KDF_INFO_ENC, KEY_LEN)
        self._mac_key = hkdf_sha256(ikm, KDF_SALT, KDF_INFO_MAC, KEY_LEN)

    # -- key material is never exposed; tests use the derivation helpers ----
    def __repr__(self) -> str:  # pragma: no cover - defensive
        return "NightshadeTransport(<key redacted>)"

    # ------------------------------------------------------------------ #
    #  Encrypt                                                           #
    # ------------------------------------------------------------------ #
    def encrypt(self, plaintext: str, nonce: Optional[bytes] = None) -> str:
        """Encrypt → base64(magic ‖ version ‖ nonce ‖ ciphertext ‖ tag).

        `nonce` exists only for known-answer tests; production callers must
        leave it as None so every message gets a fresh CSPRNG nonce.
        """
        data = plaintext.encode("utf-8")
        if nonce is None:
            nonce = os.urandom(NONCE_LEN)
        elif len(nonce) != NONCE_LEN:
            raise ValueError(f"nonce must be {NONCE_LEN} bytes")

        header = MAGIC + bytes([VERSION]) + nonce
        cipher = AES.new(self._enc_key, AES.MODE_CBC, nonce)
        ciphertext = cipher.encrypt(pad(data, BLOCK))
        tag = hmac.new(self._mac_key, header + ciphertext, hashlib.sha256).digest()
        return base64.b64encode(header + ciphertext + tag).decode("ascii")

    # ------------------------------------------------------------------ #
    #  Decrypt                                                           #
    # ------------------------------------------------------------------ #
    def decrypt(self, envelope_b64: str) -> str:
        """Verify then decrypt. Raises TransportError subclasses; never returns None."""
        if isinstance(envelope_b64, bytes):
            envelope_b64 = envelope_b64.decode("ascii", errors="replace")
        body = (envelope_b64 or "").strip()
        if not body:
            raise LegacyEnvelopeError("empty body")

        try:
            raw = base64.b64decode(body, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise LegacyEnvelopeError("body is not valid base64") from exc

        if len(raw) < OVERHEAD + BLOCK:
            raise LegacyEnvelopeError(f"envelope too short ({len(raw)} B)")
        if raw[: len(MAGIC)] != MAGIC:
            raise LegacyEnvelopeError("missing NSC4 magic (legacy or foreign format)")
        if raw[len(MAGIC)] != VERSION:
            raise TransportError(f"unsupported envelope version {raw[len(MAGIC)]}")

        header = raw[:HEADER_LEN]
        tag = raw[-TAG_LEN:]
        ciphertext = raw[HEADER_LEN:-TAG_LEN]

        expected = hmac.new(self._mac_key, header + ciphertext, hashlib.sha256).digest()
        # compare_digest: constant time, and covers the F-15 "silently wrong" class
        if not hmac.compare_digest(expected, tag):
            raise AuthenticationError("HMAC verification failed")

        nonce = raw[len(MAGIC) + 1 : HEADER_LEN]
        cipher = AES.new(self._enc_key, AES.MODE_CBC, nonce)
        try:
            plaintext = unpad(cipher.decrypt(ciphertext), BLOCK)
        except ValueError as exc:
            raise AuthenticationError("PKCS7 padding invalid after MAC pass") from exc
        return plaintext.decode("utf-8")

    # Convenience for call sites that want the historical `None` on failure.
    def try_decrypt(self, envelope_b64: str) -> Optional[str]:
        try:
            return self.decrypt(envelope_b64)
        except TransportError:
            return None


# --------------------------------------------------------------------------- #
#  Known-answer vectors                                                       #
#  The PowerShell snippet is generated from these same constants, so a change  #
#  to any parameter breaks tests/test_crypto_transport.py *and* the implant.   #
# --------------------------------------------------------------------------- #
KAT_PASSPHRASE = "nightshade-kat-passphrase"
KAT_NONCE = bytes.fromhex("000102030405060708090a0b0c0d0e0f")   # fixed, test-only
KAT_ENC_KEY = "4b96028fa07c833b7938e2bd0e32d7ef1a3b75ab66f985e8352ca1098ec18f98"
KAT_PLAINTEXT = '{"type":"checkin","seq":1}'
KAT_ENVELOPE = "TlNDNAQAAQIDBAUGBwgJCgs"  # prefix assertion only; full vector in tests
