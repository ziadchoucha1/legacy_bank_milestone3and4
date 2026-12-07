"""
Known-answer tests (official test vectors) and negative tests for the
from-scratch primitives. Where the independent `cryptography` library is
installed, random inputs are also cross-checked against it (test-only: the
application never imports it). Those cross-checks are skipped if it is absent.
"""
import hashlib
import hmac
import os
import unittest

from lbcrypto import aes_gcm, dh, kdf, rsa_pss

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    HAVE_REF = True
except ImportError:
    HAVE_REF = False


class TestAES(unittest.TestCase):
    def test_sbox_generated_correctly(self):
        # FIPS-197 Figure 7 spot values
        self.assertEqual(aes_gcm.SBOX[0x00], 0x63)
        self.assertEqual(aes_gcm.SBOX[0x01], 0x7C)
        self.assertEqual(aes_gcm.SBOX[0xFF], 0x16)
        self.assertEqual(len(set(aes_gcm.SBOX)), 256)          # a permutation

    def test_fips197_aes256_vector(self):
        # FIPS-197 Appendix C.3
        rk = aes_gcm.expand_key(bytes(range(32)))
        ct = aes_gcm.aes_encrypt_block(rk, bytes.fromhex("00112233445566778899aabbccddeeff"))
        self.assertEqual(ct.hex(), "8ea2b7ca516745bfeafc49904b496089")

    def test_key_must_be_256_bit(self):
        with self.assertRaises(ValueError):
            aes_gcm.expand_key(bytes(16))


class TestGCM(unittest.TestCase):
    def test_gcm_spec_case_13(self):
        c, t = aes_gcm.encrypt(bytes(32), bytes(12), b"")
        self.assertEqual(c, b"")
        self.assertEqual(t.hex(), "530f8afbc74536b9a963b4f1c4cb738b")

    def test_gcm_spec_case_14(self):
        c, t = aes_gcm.encrypt(bytes(32), bytes(12), bytes(16))
        self.assertEqual(c.hex(), "cea7403d4d606b6e074ec5d3baf39d18")
        self.assertEqual(t.hex(), "d0d1c8a799996bf0265b98b5d48ab919")

    def test_roundtrip_with_aad(self):
        k, n = os.urandom(32), os.urandom(12)
        c, t = aes_gcm.encrypt(k, n, b"TXN amount=250.00", b"header")
        self.assertEqual(aes_gcm.decrypt(k, n, c, t, b"header"), b"TXN amount=250.00")

    def _setup(self):
        k, n = os.urandom(32), os.urandom(12)
        c, t = aes_gcm.encrypt(k, n, b"PAY ACC200 250.00 EGP" * 3, b"aad")
        return k, n, c, t

    def test_modified_ciphertext_rejected(self):
        k, n, c, t = self._setup()
        bad = bytearray(c); bad[5] ^= 1
        with self.assertRaises(aes_gcm.AuthenticationError):
            aes_gcm.decrypt(k, n, bytes(bad), t, b"aad")

    def test_modified_tag_rejected(self):
        k, n, c, t = self._setup()
        with self.assertRaises(aes_gcm.AuthenticationError):
            aes_gcm.decrypt(k, n, c, t[:-1] + bytes([t[-1] ^ 1]), b"aad")

    def test_modified_aad_rejected(self):
        k, n, c, t = self._setup()
        with self.assertRaises(aes_gcm.AuthenticationError):
            aes_gcm.decrypt(k, n, c, t, b"aaD")

    def test_wrong_nonce_rejected(self):
        k, n, c, t = self._setup()
        with self.assertRaises(aes_gcm.AuthenticationError):
            aes_gcm.decrypt(k, os.urandom(12), c, t, b"aad")

    def test_wrong_key_rejected(self):
        k, n, c, t = self._setup()
        with self.assertRaises(aes_gcm.AuthenticationError):
            aes_gcm.decrypt(os.urandom(32), n, c, t, b"aad")

    def test_malformed_inputs_rejected(self):
        k, n, c, t = self._setup()
        with self.assertRaises(ValueError):
            aes_gcm.encrypt(k, bytes(8), b"x")          # 64-bit nonce not allowed
        with self.assertRaises(aes_gcm.AuthenticationError):
            aes_gcm.decrypt(k, n, c, t[:8], b"aad")     # truncated tag

    def test_identical_blocks_encrypt_differently(self):
        k, n = os.urandom(32), os.urandom(12)
        c, _ = aes_gcm.encrypt(k, n, b"A" * 32)
        self.assertNotEqual(c[:16], c[16:])

    @unittest.skipUnless(HAVE_REF, "reference library not installed")
    def test_cross_check_against_reference(self):
        for length in (0, 1, 15, 16, 17, 31, 64, 257):
            k, n, p, a = os.urandom(32), os.urandom(12), os.urandom(length), os.urandom(length % 40)
            c, t = aes_gcm.encrypt(k, n, p, a)
            self.assertEqual(c + t, AESGCM(k).encrypt(n, p, a))


class TestKDF(unittest.TestCase):
    def test_hmac_rfc4231_case1(self):
        self.assertEqual(kdf.hmac_sha256(b"\x0b" * 20, b"Hi There").hex(),
                         "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")

    def test_hmac_matches_stdlib(self):
        for key in (b"", b"k", b"x" * 64, b"y" * 100):
            self.assertEqual(kdf.hmac_sha256(key, b"msg"), hmac.new(key, b"msg", hashlib.sha256).digest())

    def test_hkdf_rfc5869_case1(self):
        prk = kdf.hkdf_extract(bytes(range(13)), b"\x0b" * 22)
        self.assertEqual(prk.hex(), "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
        okm = kdf.hkdf_expand(prk, bytes(range(0xF0, 0xFA)), 42)
        self.assertEqual(okm.hex(), "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                                    "34007208d5b887185865")


class TestRSA(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa_pss.generate_keypair(2048)

    def test_key_properties(self):
        k = self.key
        self.assertEqual(k.n.bit_length(), 2048)
        self.assertEqual(k.p * k.q, k.n)
        self.assertEqual(pow(pow(12345, k.e, k.n), k.d, k.n), 12345)

    def test_sign_verify(self):
        sig = rsa_pss.sign(self.key, b"transaction")
        rsa_pss.verify(self.key.public_key(), b"transaction", sig)

    def test_signatures_are_randomised(self):
        self.assertNotEqual(rsa_pss.sign(self.key, b"m"), rsa_pss.sign(self.key, b"m"))

    def test_changed_message_rejected(self):
        sig = rsa_pss.sign(self.key, b"amount=250.00")
        with self.assertRaises(rsa_pss.SignatureError):
            rsa_pss.verify(self.key.public_key(), b"amount=25000.00", sig)

    def test_changed_signature_rejected(self):
        sig = bytearray(rsa_pss.sign(self.key, b"m")); sig[100] ^= 1
        with self.assertRaises(rsa_pss.SignatureError):
            rsa_pss.verify(self.key.public_key(), b"m", bytes(sig))

    def test_wrong_key_rejected(self):
        other = rsa_pss.generate_keypair(1024)
        with self.assertRaises(rsa_pss.SignatureError):
            rsa_pss.verify(self.key.public_key(), b"m", rsa_pss.sign(other, b"m"))

    def test_miller_rabin(self):
        self.assertTrue(rsa_pss.is_probable_prime(2 ** 127 - 1))       # Mersenne prime
        self.assertFalse(rsa_pss.is_probable_prime(561))               # Carmichael number
        self.assertFalse(rsa_pss.is_probable_prime((2 ** 61 - 1) * (2 ** 31 - 1)))

    @unittest.skipUnless(HAVE_REF, "reference library not installed")
    def test_cross_check_both_directions(self):
        k = self.key
        pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
        ref_pub = rsa.RSAPublicNumbers(k.e, k.n).public_key()
        ref_pub.verify(rsa_pss.sign(k, b"ours"), b"ours", pss, hashes.SHA256())       # theirs verifies ours
        ref_priv = rsa.RSAPrivateNumbers(k.p, k.q, k.d, k.dp, k.dq, k.qinv,
                                         rsa.RSAPublicNumbers(k.e, k.n)).private_key()
        rsa_pss.verify(k.public_key(), b"theirs", ref_priv.sign(b"theirs", pss, hashes.SHA256()))


class TestDH(unittest.TestCase):
    def test_group_is_safe_prime(self):
        self.assertEqual(dh.P.bit_length(), 2048)
        self.assertTrue(rsa_pss.is_probable_prime(dh.P))
        self.assertTrue(rsa_pss.is_probable_prime(dh.Q))

    def test_both_sides_agree(self):
        a, b = dh.generate_private_key(), dh.generate_private_key()
        self.assertEqual(dh.shared_secret(a, dh.public_key(b)), dh.shared_secret(b, dh.public_key(a)))

    def test_fresh_private_values(self):
        self.assertEqual(len({dh.generate_private_key() for _ in range(20)}), 20)

    def test_invalid_public_values_rejected(self):
        bad = [0, 1, dh.P - 1, dh.P, dh.P + 5, -3]
        # an element OUTSIDE the order-q subgroup (its q-th power is p-1)
        y = next(v for v in range(2, 50) if pow(v, dh.Q, dh.P) == dh.P - 1)
        bad.append(y)
        for v in bad:
            with self.subTest(v=v), self.assertRaises(dh.DHError):
                dh.validate_public_key(v)


if __name__ == "__main__":
    unittest.main()
