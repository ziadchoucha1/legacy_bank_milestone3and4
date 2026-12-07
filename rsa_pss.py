"""
RSA key generation and RSASSA-PSS signatures with SHA-256 (RFC 8017), from scratch.

  Key generation : random primes found with the Miller-Rabin test, e = 65537,
                   d = e^-1 mod lcm(p-1, q-1) via the extended Euclidean algorithm.
  Signing        : EMSA-PSS-ENCODE (salted, MGF1-SHA256) then s = EM^d mod n
                   (computed with the Chinese Remainder Theorem for speed).
  Verification   : m = s^e mod n, then EMSA-PSS-VERIFY.

Limitations: not constant-time (pow() timing, CRT without blinding), no
fault-attack countermeasures, keys stored as plain JSON on disk.
"""
from __future__ import annotations

import hashlib
import secrets

HASH_LEN = 32          # SHA-256
SALT_LEN = 32          # PSS salt length = hash length (common choice)
PUBLIC_EXPONENT = 65537


class SignatureError(Exception):
    """Raised when an RSA-PSS signature is invalid."""


# ---------------------------------------------------------------------------
# Number theory helpers
# ---------------------------------------------------------------------------

_SMALL_PRIMES = [p for p in range(3, 2000) if all(p % d for d in range(2, int(p ** 0.5) + 1))]


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Miller-Rabin: probability a composite passes 40 random rounds is <= 4^-40."""
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False
    for p in _SMALL_PRIMES:                       # cheap trial division first
        if n == p:
            return True
        if n % p == 0:
            return False
    # Write n - 1 = 2^r * d with d odd.
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2          # random base in [2, n-2]
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False                          # 'a' is a witness: n is composite
    return True


def generate_prime(bits: int) -> int:
    while True:
        # Set the top two bits (so p*q has exactly 2*bits bits) and the low bit (odd).
        candidate = secrets.randbits(bits) | (0b11 << (bits - 2)) | 1
        if is_probable_prime(candidate):
            return candidate


def egcd(a: int, b: int) -> tuple[int, int, int]:
    """Extended Euclid: returns (g, x, y) with a*x + b*y = g = gcd(a, b)."""
    x0, y0, x1, y1 = 1, 0, 0, 1
    while b:
        q = a // b
        a, b = b, a - q * b
        x0, x1 = x1, x0 - q * x1
        y0, y1 = y1, y0 - q * y1
    return a, x0, y0


def mod_inverse(a: int, m: int) -> int:
    g, x, _ = egcd(a % m, m)
    if g != 1:
        raise ValueError("value has no modular inverse")
    return x % m


def i2osp(x: int, length: int) -> bytes:
    """Integer-to-Octet-String primitive (big-endian, fixed length)."""
    return x.to_bytes(length, "big")


def os2ip(data: bytes) -> int:
    return int.from_bytes(data, "big")


# ---------------------------------------------------------------------------
# Keys
# ---------------------------------------------------------------------------

class RSAPublicKey:
    def __init__(self, n: int, e: int):
        self.n, self.e = n, e

    @property
    def bits(self) -> int:
        return self.n.bit_length()

    @property
    def byte_len(self) -> int:
        return (self.bits + 7) // 8

    def to_dict(self) -> dict:
        return {"n": format(self.n, "x"), "e": self.e}

    @classmethod
    def from_dict(cls, d: dict) -> "RSAPublicKey":
        return cls(int(d["n"], 16), int(d["e"]))

    def fingerprint(self) -> str:
        """SHA-256 over the canonical public key - safe to display."""
        digest = hashlib.sha256(f"rsa:{self.n:x}:{self.e:x}".encode()).hexdigest()
        return "SHA256:" + ":".join(digest[i:i + 2] for i in range(0, 32, 2))


class RSAPrivateKey:
    def __init__(self, n, e, d, p, q):
        self.n, self.e, self.d, self.p, self.q = n, e, d, p, q
        # CRT parameters (RFC 8017 section 3.2)
        self.dp = d % (p - 1)
        self.dq = d % (q - 1)
        self.qinv = mod_inverse(q, p)

    def public_key(self) -> RSAPublicKey:
        return RSAPublicKey(self.n, self.e)

    def to_dict(self) -> dict:
        return {k: format(getattr(self, k), "x") for k in ("n", "e", "d", "p", "q")}

    @classmethod
    def from_dict(cls, d: dict) -> "RSAPrivateKey":
        return cls(*(int(d[k], 16) for k in ("n", "e", "d", "p", "q")))

    def __repr__(self):  # never print private numbers by accident
        return f"<RSAPrivateKey {self.n.bit_length()} bits, {self.public_key().fingerprint()}>"


def generate_keypair(bits: int = 2048) -> RSAPrivateKey:
    e = PUBLIC_EXPONENT
    while True:
        p = generate_prime(bits // 2)
        q = generate_prime(bits // 2)
        if p == q:
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        lam = (p - 1) * (q - 1) // egcd(p - 1, q - 1)[0]     # Carmichael lambda(n) = lcm(p-1, q-1)
        if egcd(e, lam)[0] != 1:
            continue
        d = mod_inverse(e, lam)
        return RSAPrivateKey(n, e, d, p, q)


# ---------------------------------------------------------------------------
# RSA primitives (RFC 8017 section 5.2)
# ---------------------------------------------------------------------------

def rsasp1(key: RSAPrivateKey, m: int) -> int:
    """Signature primitive s = m^d mod n, computed with CRT: two half-size exponentiations."""
    if not 0 <= m < key.n:
        raise ValueError("message representative out of range")
    s1 = pow(m, key.dp, key.p)
    s2 = pow(m, key.dq, key.q)
    h = (key.qinv * (s1 - s2)) % key.p
    return s2 + h * key.q


def rsavp1(key: RSAPublicKey, s: int) -> int:
    """Verification primitive m = s^e mod n."""
    if not 0 <= s < key.n:
        raise SignatureError("signature representative out of range")
    return pow(s, key.e, key.n)


# ---------------------------------------------------------------------------
# EMSA-PSS encoding (RFC 8017 section 9.1)
# ---------------------------------------------------------------------------

def mgf1(seed: bytes, length: int) -> bytes:
    """Mask Generation Function 1: SHA256(seed || counter) blocks concatenated."""
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def emsa_pss_encode(message: bytes, em_bits: int, salt: bytes | None = None) -> bytes:
    em_len = (em_bits + 7) // 8
    m_hash = hashlib.sha256(message).digest()
    if em_len < HASH_LEN + SALT_LEN + 2:
        raise ValueError("modulus too small for PSS")
    if salt is None:
        salt = secrets.token_bytes(SALT_LEN)          # fresh random salt -> probabilistic signature
    m_prime = b"\x00" * 8 + m_hash + salt
    h = hashlib.sha256(m_prime).digest()
    ps = b"\x00" * (em_len - SALT_LEN - HASH_LEN - 2)
    db = ps + b"\x01" + salt
    db_mask = mgf1(h, em_len - HASH_LEN - 1)
    masked_db = bytearray(a ^ b for a, b in zip(db, db_mask))
    masked_db[0] &= 0xFF >> (8 * em_len - em_bits)    # clear unused leftmost bits
    return bytes(masked_db) + h + b"\xbc"


def emsa_pss_verify(message: bytes, em: bytes, em_bits: int) -> bool:
    em_len = (em_bits + 7) // 8
    m_hash = hashlib.sha256(message).digest()
    if em_len < HASH_LEN + SALT_LEN + 2 or len(em) != em_len:
        return False
    if em[-1] != 0xBC:
        return False
    masked_db, h = em[:em_len - HASH_LEN - 1], em[em_len - HASH_LEN - 1:-1]
    unused_bits = 8 * em_len - em_bits
    if unused_bits and (masked_db[0] >> (8 - unused_bits)) != 0:
        return False                              # unused leftmost bits must be zero
    db_mask = mgf1(h, em_len - HASH_LEN - 1)
    db = bytearray(a ^ b for a, b in zip(masked_db, db_mask))
    db[0] &= 0xFF >> unused_bits
    ps_len = em_len - HASH_LEN - SALT_LEN - 2
    if any(db[:ps_len]) or db[ps_len] != 0x01:
        return False
    salt = bytes(db[-SALT_LEN:])
    h_check = hashlib.sha256(b"\x00" * 8 + m_hash + salt).digest()
    return secrets.compare_digest(h, h_check)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def sign(key: RSAPrivateKey, message: bytes) -> bytes:
    """RSASSA-PSS-SIGN with SHA-256, MGF1-SHA256, 32-byte salt."""
    mod_bits = key.n.bit_length()
    em = emsa_pss_encode(message, mod_bits - 1)
    s = rsasp1(key, os2ip(em))
    return i2osp(s, (mod_bits + 7) // 8)


def verify(key: RSAPublicKey, message: bytes, signature: bytes) -> None:
    """RSASSA-PSS-VERIFY. Returns None on success, raises SignatureError otherwise."""
    k = key.byte_len
    if len(signature) != k:
        raise SignatureError("signature has wrong length")
    m = rsavp1(key, os2ip(signature))
    em_bits = key.bits - 1
    em_len = (em_bits + 7) // 8
    if m >= 1 << (8 * em_len):
        raise SignatureError("invalid signature")
    if not emsa_pss_verify(message, i2osp(m, em_len), em_bits):
        raise SignatureError("invalid signature")
