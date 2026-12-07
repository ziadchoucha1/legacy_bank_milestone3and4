"""
AES-256-GCM implemented from scratch (educational).

Part 1  AES-256 block cipher  - FIPS-197
Part 2  GCM mode              - NIST SP 800-38D

GCM only ever uses the AES *forward* (encrypt) direction: decryption in GCM
is the same counter-mode keystream XOR, so no inverse cipher is needed.

Security limitations (explain in the viva):
  * Table look-ups and Python big-integer arithmetic are NOT constant-time,
    so this code would leak timing information to a local attacker.
  * Python cannot reliably wipe keys from memory (immutable bytes objects).
  * Use a vetted library (e.g. OpenSSL via `cryptography`) in real systems.
"""
from __future__ import annotations

import hmac  # used ONLY for hmac.compare_digest (constant-time equality check)

BLOCK_SIZE = 16          # AES always works on 128-bit (16-byte) blocks
KEY_SIZE = 32            # AES-256 -> 32-byte key
NONCE_SIZE = 12          # 96-bit nonce, the size recommended by SP 800-38D
TAG_SIZE = 16            # full 128-bit authentication tag
NUM_ROUNDS = 14          # AES-256 uses 14 rounds (Nr = 14)


class AuthenticationError(Exception):
    """Raised when a GCM tag does not verify. No plaintext is released."""


# ===========================================================================
# Part 1: AES-256 block cipher (FIPS-197)
# ===========================================================================

# ---- Arithmetic in GF(2^8) with the AES polynomial x^8+x^4+x^3+x+1 (0x11B) ----

def xtime(a: int) -> int:
    """Multiply a byte by x (i.e. by 2) in GF(2^8)."""
    a <<= 1
    if a & 0x100:          # overflowed past 8 bits -> reduce by the AES polynomial
        a ^= 0x11B
    return a & 0xFF


def gf_mul(a: int, b: int) -> int:
    """Multiply two bytes in GF(2^8) using shift-and-add ("Russian peasant")."""
    result = 0
    while b:
        if b & 1:
            result ^= a    # addition in GF(2^8) is XOR
        a = xtime(a)
        b >>= 1
    return result


def _build_sbox() -> list[int]:
    """
    Build the AES S-box from its mathematical definition instead of pasting a
    256-entry table (this avoids typos and shows where the table comes from):
        1. b = multiplicative inverse of x in GF(2^8)   (0 maps to 0)
        2. affine transform: s = b ^ rotl(b,1) ^ rotl(b,2) ^ rotl(b,3) ^ rotl(b,4) ^ 0x63
    """
    def rotl8(v: int, n: int) -> int:
        return ((v << n) | (v >> (8 - n))) & 0xFF

    sbox = []
    for x in range(256):
        inv = 0
        if x:
            # In GF(2^8) every non-zero x satisfies x^255 = 1, so x^254 = x^-1.
            inv, base, exp = 1, x, 254
            while exp:
                if exp & 1:
                    inv = gf_mul(inv, base)
                base = gf_mul(base, base)
                exp >>= 1
        s = inv ^ rotl8(inv, 1) ^ rotl8(inv, 2) ^ rotl8(inv, 3) ^ rotl8(inv, 4) ^ 0x63
        sbox.append(s)
    return sbox


SBOX = _build_sbox()
assert SBOX[0x00] == 0x63 and SBOX[0x53] == 0xED  # spot-check against FIPS-197 Fig. 7


# ---- Key expansion (FIPS-197 section 5.2) ----

def expand_key(key: bytes) -> list[list[int]]:
    """
    Expand a 32-byte AES-256 key into 15 round keys of 16 bytes each.
    The schedule works on 4-byte words w[0..59]; Nk = 8 words of key material.
    """
    if len(key) != KEY_SIZE:
        raise ValueError("AES-256 requires a 32-byte key")
    nk = 8
    total_words = 4 * (NUM_ROUNDS + 1)                     # 60 words
    words = [list(key[4 * i: 4 * i + 4]) for i in range(nk)]
    rcon = 1                                               # round constant, doubles in GF(2^8)
    for i in range(nk, total_words):
        temp = list(words[i - 1])
        if i % nk == 0:
            temp = temp[1:] + temp[:1]                     # RotWord: cyclic left shift
            temp = [SBOX[b] for b in temp]                 # SubWord: S-box each byte
            temp[0] ^= rcon                                # XOR the round constant
            rcon = xtime(rcon)
        elif i % nk == 4:
            temp = [SBOX[b] for b in temp]                 # extra SubWord for 256-bit keys
        words.append([words[i - nk][j] ^ temp[j] for j in range(4)])
    # Group every 4 words into one 16-byte round key.
    return [sum(words[4 * r: 4 * r + 4], []) for r in range(NUM_ROUNDS + 1)]


# ---- The four round transformations ----
# The 16-byte state is stored column by column: state[row + 4*col].

def add_round_key(state: list[int], round_key: list[int]) -> None:
    for i in range(16):
        state[i] ^= round_key[i]


def sub_bytes(state: list[int]) -> None:
    for i in range(16):
        state[i] = SBOX[state[i]]


def shift_rows(state: list[int]) -> None:
    """Row r is rotated left by r positions (row 0 unchanged)."""
    old = state[:]
    for row in range(4):
        for col in range(4):
            state[row + 4 * col] = old[row + 4 * ((col + row) % 4)]


def mix_columns(state: list[int]) -> None:
    """Each column is multiplied by the fixed matrix [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]."""
    for col in range(4):
        a0, a1, a2, a3 = state[4 * col: 4 * col + 4]
        state[4 * col + 0] = xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3
        state[4 * col + 1] = a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3
        state[4 * col + 2] = a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3)
        state[4 * col + 3] = (xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3)


def aes_encrypt_block(round_keys: list[list[int]], block: bytes) -> bytes:
    """Encrypt one 16-byte block with pre-expanded AES-256 round keys."""
    if len(block) != BLOCK_SIZE:
        raise ValueError("AES block must be 16 bytes")
    state = list(block)
    add_round_key(state, round_keys[0])                    # initial whitening
    for rnd in range(1, NUM_ROUNDS):                       # rounds 1..13
        sub_bytes(state)
        shift_rows(state)
        mix_columns(state)
        add_round_key(state, round_keys[rnd])
    sub_bytes(state)                                       # final round 14: no MixColumns
    shift_rows(state)
    add_round_key(state, round_keys[NUM_ROUNDS])
    return bytes(state)


# ===========================================================================
# Part 2: Galois/Counter Mode (NIST SP 800-38D)
# ===========================================================================

# Reduction constant for GF(2^128) with polynomial x^128 + x^7 + x^2 + x + 1,
# written in GCM's "reflected" bit order: 11100001 followed by 120 zero bits.
_R = 0xE1 << 120


def gf128_mul(x: int, y: int) -> int:
    """
    Multiply two 128-bit blocks in GF(2^128) (SP 800-38D, Algorithm 1).
    Bit 0 of a GCM block is the MOST significant bit of the integer.
    """
    z, v = 0, y
    for i in range(127, -1, -1):        # walk the bits of x from MSB to LSB
        if (x >> i) & 1:
            z ^= v
        if v & 1:                       # v = v * x  (a right shift in GCM bit order)
            v = (v >> 1) ^ _R
        else:
            v >>= 1
    return z


def ghash(h: int, aad: bytes, ciphertext: bytes) -> int:
    """
    GHASH_H(A || pad || C || pad || len(A)_64 || len(C)_64).
    A polynomial-evaluation MAC: Y_i = (Y_{i-1} XOR X_i) * H.
    """
    def blocks(data: bytes):
        for i in range(0, len(data), 16):
            yield data[i:i + 16].ljust(16, b"\x00")      # zero-pad the last partial block

    y = 0
    for blk in blocks(aad):
        y = gf128_mul(y ^ int.from_bytes(blk, "big"), h)
    for blk in blocks(ciphertext):
        y = gf128_mul(y ^ int.from_bytes(blk, "big"), h)
    # Final length block: bit lengths of A and C as two 64-bit big-endian numbers.
    length_block = (len(aad) * 8).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big")
    y = gf128_mul(y ^ int.from_bytes(length_block, "big"), h)
    return y


def _inc32(counter_block: bytes) -> bytes:
    """Increment the right-most 32 bits of the counter block (mod 2^32)."""
    prefix, ctr = counter_block[:12], int.from_bytes(counter_block[12:], "big")
    return prefix + ((ctr + 1) & 0xFFFFFFFF).to_bytes(4, "big")


def _gctr(round_keys, initial_counter: bytes, data: bytes) -> bytes:
    """Counter mode: XOR data with E(K, CB1), E(K, CB2), ... (SP 800-38D, Algorithm 3)."""
    out = bytearray()
    counter = initial_counter
    for i in range(0, len(data), 16):
        keystream = aes_encrypt_block(round_keys, counter)
        chunk = data[i:i + 16]
        out.extend(b ^ k for b, k in zip(chunk, keystream))
        counter = _inc32(counter)
    return bytes(out)


def _check_inputs(key: bytes, nonce: bytes) -> None:
    if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_SIZE:
        raise ValueError("AES-256-GCM key must be exactly 32 bytes")
    if not isinstance(nonce, (bytes, bytearray)) or len(nonce) != NONCE_SIZE:
        # We deliberately accept only 96-bit nonces (the fast, recommended path).
        raise ValueError("GCM nonce must be exactly 12 bytes")


def _setup(key: bytes, nonce: bytes):
    round_keys = expand_key(bytes(key))
    h = int.from_bytes(aes_encrypt_block(round_keys, b"\x00" * 16), "big")  # hash subkey H = E(K, 0^128)
    j0 = bytes(nonce) + b"\x00\x00\x00\x01"                                 # pre-counter block J0 = IV || 0^31 || 1
    return round_keys, h, j0


def _compute_tag(round_keys, h: int, j0: bytes, aad: bytes, ciphertext: bytes) -> bytes:
    s = ghash(h, aad, ciphertext)
    # T = E(K, J0) XOR S  -- encrypting the GHASH value makes the tag unforgeable.
    return _gctr(round_keys, j0, s.to_bytes(16, "big"))


def encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
    """
    AES-256-GCM authenticated encryption.
    Returns (ciphertext, tag). The same (key, nonce) pair must NEVER be reused.
    """
    _check_inputs(key, nonce)
    round_keys, h, j0 = _setup(key, nonce)
    ciphertext = _gctr(round_keys, _inc32(j0), plaintext)   # data uses counters J0+1, J0+2, ...
    tag = _compute_tag(round_keys, h, j0, aad, ciphertext)
    return ciphertext, tag


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    """
    AES-256-GCM authenticated decryption.
    The tag is recomputed and checked FIRST; plaintext is only produced if it matches.
    """
    _check_inputs(key, nonce)
    if not isinstance(tag, (bytes, bytearray)) or len(tag) != TAG_SIZE:
        raise AuthenticationError("malformed tag (must be 16 bytes)")
    round_keys, h, j0 = _setup(key, nonce)
    expected = _compute_tag(round_keys, h, j0, aad, ciphertext)
    if not hmac.compare_digest(expected, bytes(tag)):       # constant-time comparison
        raise AuthenticationError("GCM tag mismatch: ciphertext, AAD, nonce or key is wrong")
    return _gctr(round_keys, _inc32(j0), ciphertext)
