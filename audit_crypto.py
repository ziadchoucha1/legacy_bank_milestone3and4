"""
"No outdated crypto" audit (Milestone 4, Task 4.1).

Produces VERIFIABLE evidence from the project itself rather than a claim:

  1. Runtime trap   - hashlib.md5 / sha1 / new('md5'...) are replaced with traps
                      that raise, then a full handshake + signed, encrypted
                      transaction is run in-process. If any code path used MD5 or
                      SHA-1 the run would fail.
  2. Module check   - lists every module loaded by that run; confirms no external
                      crypto library (PyCryptodome 'Crypto', 'cryptography') and
                      nothing from legacy_m2/ was imported.
  3. Static scan    - parses (AST) every project file the run loaded, looking for
                      DES/3DES/ECB/MD5/SHA-1/RC4 in imports, names, attributes and
                      string constants (comments/docstrings excluded).
  4. Positive control - the same scanner is run on legacy_m2/ and MUST find DES/ECB,
                      proving the scanner can detect what it looks for.
  5. Known-answer tests for the algorithms that ARE used.

    python audit_crypto.py        (exit code 0 = pass)
"""
from __future__ import annotations

import ast
import hashlib
import re
import sys
import tempfile
from pathlib import Path

BASE = Path(__file__).resolve().parent
FORBIDDEN = re.compile(r"(?<![A-Za-z])(DES|3DES|TripleDES|DES3|ECB|MODE_ECB|MD5|SHA-?1|RC4)(?![A-Za-z0-9])",
                       re.IGNORECASE)
FORBIDDEN_MODULES = ("Crypto", "Cryptodome", "cryptography", "des", "pyDes", "nacl")
results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" - {detail}" if detail else ""))


# ---------------------------------------------------------------------------
# 1. Runtime trap
# ---------------------------------------------------------------------------

def install_traps():
    def trap(name):
        def _raise(*a, **k):
            raise RuntimeError(f"FORBIDDEN HASH USED: {name}")
        return _raise
    hashlib.md5 = trap("md5")
    hashlib.sha1 = trap("sha1")
    real_new = hashlib.new

    def guarded_new(name, *a, **k):
        if name.lower().replace("-", "") in ("md5", "sha1", "md4", "ripemd160"):
            raise RuntimeError(f"FORBIDDEN HASH USED: {name}")
        return real_new(name, *a, **k)
    hashlib.new = guarded_new


def runtime_run() -> tuple[bool, str]:
    import threading
    from client import BankClient, make_transaction
    from server import BankServer
    with tempfile.TemporaryDirectory() as tmp:
        srv = BankServer(log_path=Path(tmp) / "log.jsonl", quiet=True)
        ready, holder = threading.Event(), []
        threading.Thread(target=srv.serve_forever, args=("127.0.0.1", 0, ready, holder), daemon=True).start()
        ready.wait(5)
        client = BankClient("127.0.0.1", holder[0].getsockname()[1], quiet=True, rekey_after=1)
        try:
            client.connect()
            ack1 = client.send_transaction(make_transaction(1))
            ack2 = client.send_transaction(make_transaction(2))     # forces a rekey too
        finally:
            client.close()
            holder[0].close()
        ok = ack1["status"] == ack2["status"] == "ACCEPTED"
        return ok, (f"2 handshakes + 2 signed AES-256-GCM transactions accepted; "
                    f"session key-ids {client.history[0][2]} -> {client.history[1][2]}")


# ---------------------------------------------------------------------------
# 3. Static AST scan
# ---------------------------------------------------------------------------

def scan_file(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    docstrings = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.body and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant):
                docstrings.add(id(node.body[0].value))
    hits = []
    for node in ast.walk(tree):
        text = None
        if isinstance(node, ast.Import):
            text = " ".join(a.name for a in node.names)
            if any(a.name.split(".")[0] in FORBIDDEN_MODULES for a in node.names):
                hits.append(f"line {node.lineno}: imports crypto library '{text}'")
        elif isinstance(node, ast.ImportFrom):
            text = f"{node.module} " + " ".join(a.name for a in node.names)
            if (node.module or "").split(".")[0] in FORBIDDEN_MODULES:
                hits.append(f"line {node.lineno}: imports crypto library '{node.module}'")
        elif isinstance(node, ast.Name):
            text = node.id
        elif isinstance(node, ast.Attribute):
            text = node.attr
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings:
            text = node.value
        if text and FORBIDDEN.search(text):
            hits.append(f"line {getattr(node, 'lineno', '?')}: '{FORBIDDEN.search(text).group(0)}' in {text[:60]!r}")
    return sorted(set(hits))


def main() -> int:
    sys.path.insert(0, str(BASE))
    print("=" * 92)
    print("LEGACY BANK - 'NO OUTDATED CRYPTO' AUDIT (Milestone 4, Task 4.1)")
    print("=" * 92)

    print("\n1) Runtime trap: MD5/SHA-1 disabled, then a full client/server session is executed")
    install_traps()
    from setup_pki import ensure_pki
    ensure_pki()
    try:
        ok, detail = runtime_run()
        check("Handshake, rekey and transactions run with MD5/SHA-1 trapped", ok, detail)
    except RuntimeError as exc:
        check("Handshake, rekey and transactions run with MD5/SHA-1 trapped", False, str(exc))

    print("\n2) Modules actually loaded by the client + server run")
    loaded_project, external = [], []
    for name, mod in sorted(sys.modules.items()):
        f = getattr(mod, "__file__", None)
        if not f:
            continue
        p = Path(f).resolve()
        if BASE in p.parents and p.name != Path(__file__).name:
            loaded_project.append(p)
        if name.split(".")[0] in FORBIDDEN_MODULES:
            external.append(name)
    check("No external crypto library loaded (Crypto/Cryptodome/cryptography/...)", not external,
          ", ".join(external) or "none loaded")
    legacy = [p for p in loaded_project if "legacy_m2" in p.parts]
    check("Nothing from legacy_m2/ (DES-ECB code) loaded", not legacy, f"{len(loaded_project)} project modules loaded")
    for p in sorted(set(loaded_project)):
        print(f"         loaded: {p.relative_to(BASE)}")

    print("\n3) Static scan of every loaded project file for DES/3DES/ECB/MD5/SHA-1/RC4")
    total_hits = 0
    for p in sorted(set(loaded_project)):
        hits = scan_file(p)
        total_hits += len(hits)
        for h in hits:
            print(f"         {p.relative_to(BASE)} {h}")
    check("No outdated algorithm referenced in running code", total_hits == 0,
          f"{len(set(loaded_project))} files scanned, {total_hits} findings")

    print("\n4) Positive control: the same scanner on the archived Milestone 2 code")
    legacy_hits = 0
    for p in sorted((BASE / "legacy_m2").glob("*.py")):
        hits = scan_file(p)
        legacy_hits += len(hits)
        print(f"         legacy_m2/{p.name}: {len(hits)} findings" + (f"  e.g. {hits[0]}" if hits else ""))
    check("Scanner detects DES/ECB in legacy_m2/ (proves it works)", legacy_hits > 0,
          f"{legacy_hits} findings in archived code")

    print("\n5) Algorithms in use + known-answer tests")
    from lbcrypto import aes_gcm, dh, kdf, rsa_pss
    from pki import load_json
    import config
    import protocol
    print(f"         cipher suite: {protocol.SUITE}")
    for k, v in protocol.ALGORITHMS.items():
        print(f"         {k:<22} {v}")
    rk = aes_gcm.expand_key(bytes(range(32)))
    check("AES-256 FIPS-197 Appendix C.3 vector",
          aes_gcm.aes_encrypt_block(rk, bytes.fromhex("00112233445566778899aabbccddeeff")).hex()
          == "8ea2b7ca516745bfeafc49904b496089")
    c, t = aes_gcm.encrypt(bytes(32), bytes(12), bytes(16))
    check("AES-256-GCM test case 14 (McGrew-Viega GCM spec)",
          c.hex() == "cea7403d4d606b6e074ec5d3baf39d18" and t.hex() == "d0d1c8a799996bf0265b98b5d48ab919")
    check("HMAC-SHA256 RFC 4231 test case 1",
          kdf.hmac_sha256(b"\x0b" * 20, b"Hi There").hex()
          == "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
    check("HKDF-SHA256 RFC 5869 test case 1",
          kdf.hkdf(bytes(range(13)), b"\x0b" * 22, bytes(range(0xF0, 0xFA)), 42).hex()
          == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
    check("ffdhe2048: p and (p-1)/2 prime (safe prime), 2048 bits",
          rsa_pss.is_probable_prime(dh.P) and rsa_pss.is_probable_prime(dh.Q) and dh.P.bit_length() == 2048)
    server_bits = int(load_json(config.SERVER_CERT)["public_key"]["n"], 16).bit_length()
    client_bits = int(load_json(config.CLIENT_CERT)["public_key"]["n"], 16).bit_length()
    check("RSA key sizes >= 2048 bits", server_bits >= 2048 and client_bits >= 2048,
          f"server {server_bits}, client {client_bits}")

    passed = sum(ok for _, ok, _ in results)
    print("\n" + "=" * 92)
    print(f"AUDIT RESULT: {passed}/{len(results)} checks passed - "
          + ("NO DES, NO ECB, NO MD5/SHA-1 in the running system" if passed == len(results) else "FAILURES PRESENT"))
    print("=" * 92)
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
