"""
HMAC-SHA256 (RFC 2104) and HKDF-SHA256 (RFC 5869), written out step by step.

SHA-256 is taken from Python's standard-library hashlib (project decision).
HMAC and HKDF - the constructions that turn a hash into a MAC and a key
derivation function - are implemented here so the steps are visible.
"""
from __future__ import annotations

import hashlib

HASH_LEN = 32      # SHA-256 output size in bytes
HASH_BLOCK = 64    # SHA-256 internal block size in bytes


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hmac_sha256(key: bytes, message: bytes) -> bytes:
    """
    HMAC(K, m) = H( (K' XOR opad) || H( (K' XOR ipad) || m ) )
      K'   = key padded with zeros to the block size (hashed first if too long)
      ipad = 0x36 repeated, opad = 0x5C repeated
    The two nested hashes stop length-extension attacks on plain H(K || m).
    """
    if len(key) > HASH_BLOCK:
        key = sha256(key)
    key = key.ljust(HASH_BLOCK, b"\x00")
    inner_key = bytes(b ^ 0x36 for b in key)
    outer_key = bytes(b ^ 0x5C for b in key)
    inner = sha256(inner_key + message)
    return sha256(outer_key + inner)


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """
    Step 1 - Extract: PRK = HMAC(salt, IKM).
    Concentrates the entropy of the (non-uniform) DH shared secret into a
    uniformly random 32-byte pseudorandom key.
    """
    if not salt:
        salt = b"\x00" * HASH_LEN
    return hmac_sha256(salt, ikm)


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """
    Step 2 - Expand: T(i) = HMAC(PRK, T(i-1) || info || i), output = T(1)||T(2)||...
    'info' gives domain separation: different labels -> independent keys.
    """
    if length > 255 * HASH_LEN:
        raise ValueError("HKDF output too long")
    output, previous = b"", b""
    counter = 1
    while len(output) < length:
        previous = hmac_sha256(prk, previous + info + bytes([counter]))
        output += previous
        counter += 1
    return output[:length]


def hkdf(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    return hkdf_expand(hkdf_extract(salt, ikm), info, length)
