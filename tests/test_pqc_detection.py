"""Synthetic positive and negative detection controls; no imported crypto or live network."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from cipherrose.importers import parse_document
from cipherrose.pqc import classify, normalize, normalize_group
from cipherrose.source_feedback import analyze_source


ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "fixtures" / "pqc"
CATALOG = json.loads((ROOT / "knowledge" / "standards-v2.json").read_bytes())


def calls(path):
    return {f["algorithm"] for f in analyze_source(path)["findings"]
            if f["title"] == "Cryptographic algorithm call pattern"}


class PqcDetections(unittest.TestCase):
    def test_family_fixtures(self):
        rows = [
            ("rsa.py", "rsa", "QUANTUM-VULNERABLE"), ("ecdsa.py", "ecdsa", "QUANTUM-VULNERABLE"),
            ("ecdh.py", "ecdh", "QUANTUM-VULNERABLE"), ("eddsa.cryptoconfig.json", "eddsa", "QUANTUM-VULNERABLE"),
            ("ed25519.py", "ed25519", "QUANTUM-VULNERABLE"), ("x25519.ts", "x25519", "QUANTUM-VULNERABLE"),
            ("dh.py", "dh", "QUANTUM-VULNERABLE"), ("dsa.js", "dsa", "QUANTUM-VULNERABLE"),
            ("ml-kem.py", "ml-kem", "PQC"), ("ml-dsa.js", "ml-dsa", "PQC"), ("slh-dsa.ts", "slh-dsa", "PQC"),
            ("hybrid.cnf", "x25519mlkem768", "HYBRID"), ("aes.js", "aes-128", "SYMMETRIC/HASH"),
            ("sha2.py", "sha256", "SYMMETRIC/HASH"), ("sha3.py", "sha3-512", "SYMMETRIC/HASH"),
            ("unknown.cryptoconfig.json", "unknown", "UNKNOWN"),
        ]
        self.assertEqual({r[0] for r in rows}, {p.name for p in FIXTURES.iterdir() if p.is_file()})
        for name, expected, label in rows:
            with self.subTest(file=name):
                path = FIXTURES / name
                if path.suffix in (".json", ".cnf"):
                    [r] = parse_document("configuration" if path.suffix == ".json" else "tls-config", path.read_bytes())
                    self.assertIn(expected, r.get("algorithms", r.get("groups", [])))
                else:
                    self.assertIn(expected, calls(path))
                self.assertEqual(classify(expected, CATALOG), label)

    def test_catalog_closure_and_old_snapshot(self):
        groups = CATALOG["pqc_classification"]
        self.assertEqual(set(groups), {"QUANTUM-VULNERABLE", "PQC", "HYBRID", "SYMMETRIC/HASH", "UNKNOWN"})
        flat = [item for group in groups.values() for item in group]
        self.assertEqual(len(flat), len(set(flat)))
        self.assertEqual(set(flat), {"unknown"} | {row["id"] for row in CATALOG["algorithms"]})
        for label, group in groups.items():
            for id_ in group:
                self.assertEqual(classify(id_, CATALOG), label)
        self.assertIn("consider aes-256", CATALOG["pqc_notes"]["aes-128"].lower())
        old = json.loads((ROOT / "knowledge" / "standards-v1.json").read_bytes())
        self.assertNotIn("pqc_classification", old)
        self.assertEqual(classify("rsa", old), "UNKNOWN")

    def test_structured_provider_aliases_and_groups(self):
        raw = json.dumps({"schema": 1, "algorithms": ["mlkem768", "mldsa44", "slhdsashake256f", "X25519MLKEM768",
            "RSA-super", "SHA-384", "SHA3-256", "AES-GCM", "AES-256", "AES-128-GCM"],
            "groups": "X25519:SecP256r1MLKEM768:SecP384r1MLKEM1024:MLKEM768:MLKEM768:ffdhe3072:P-384"}).encode()
        [r] = parse_document("configuration", raw)
        self.assertEqual(r["algorithms"], sorted(["ml-kem", "ml-dsa", "slh-dsa", "x25519mlkem768", "unknown",
            "sha384", "sha3-256", "aes", "aes-256", "aes-128"]))
        self.assertEqual(r["groups"], sorted(["x25519", "secp256r1mlkem768", "secp384r1mlkem1024", "ml-kem", "dh", "ecdh"]))
        self.assertEqual(normalize_group("TLS_AES_128_GCM_SHA256"), "unknown")
        for value in ("x25519_mlkem512", "Kyber768", "Dilithium2", "X25519Kyber768Draft00", "notmlkem512",
                      "SLH-DSA-future", "ML-KEM-999", "PQC", "id-ecPublicKey", "ml-kem\u2010768"):
            self.assertEqual(normalize(value), "unknown")
        self.assertEqual(normalize("slhdsasha2128s"), "slh-dsa")
        for bad in (None, [], ["a"] * 33, [{"wrong": 0}], ["a"*129], [""]):
            with self.assertRaises(ValueError):
                parse_document("configuration", json.dumps({"schema": 1, "groups": bad}).encode())

    def test_raw_groups_are_declarations_only_and_never_expand_includes(self):
        [r] = parse_document("tls-config", b"[example]\nGroups = X25519MLKEM768:X25519 # display only\nCurves=P-384\n")
        self.assertEqual(r["groups"], ["ecdh", "x25519", "x25519mlkem768"])
        self.assertEqual(r["protocol"], "unknown")
        for data in (b".include ../../elsewhere\n", b"Groups = $ENV::SECRET\n",
                     b"keyfile=private.pem\n", b"Groups=RSA\n# -----BEGIN PRIVATE KEY-----\n",
                     b"Groups = " + b"A:" * 40 + b"Z", b"# no directive", b"A" * 32769):
            with self.assertRaisesRegex(ValueError, "^Unsupported or invalid metadata"):
                parse_document("tls-config", data)

    def test_python_alias_roles_shadowing_and_no_literal_or_comment_grep(self):
        with TemporaryDirectory() as folder:
            p = Path(folder, "snippet.py")
            p.write_text("from oqs import Signature as S\nimport oqs\nimport hashlib as h\n"
                         "S('ML-DSA-44')\nS('SLH-DSA-SHA2-128f')\noqs.KeyEncapsulation('ML-KEM-512')\n"
                         "S('ML-KEM-512')\nh.new('sha3-384')\n# oqs.Signature('not-evidence')\n"
                         "print('RSA', 'ML-KEM-768')\n", encoding="utf-8")
            self.assertEqual(calls(p), {"ml-dsa", "slh-dsa", "ml-kem", "unknown", "sha3-384"})
            p.write_text("import oqs\nx = 'ML-KEM-512'\nfoo('ML-DSA-44')\n"
                         "def helper(oqs): return oqs.Signature('ML-DSA-65')\n", encoding="utf-8")
            self.assertEqual(calls(p), set())
            p.write_text("import oqs\nfrom .doubles import oqs\noqs.KeyEncapsulation('ML-KEM-768')\n", encoding="utf-8")
            self.assertEqual(calls(p), set())

    def test_js_roles_modules_and_strings(self):
        with TemporaryDirectory() as folder:
            p = Path(folder, "fixture.ts")
            p.write_text("import * as c from 'node:crypto';\n"
                         "c.generateKeyPairSync('ml-kem-768');\nc.createHash('sha3-256');\n"
                         "crypto.subtle.generateKey({name: 'ECDSA', namedCurve: 'P-256'}, false, []);\n"
                         "crypto.subtle.digest('SHA-256', data);\n"
                         "import {ml_kem768 as k} from '@noble/post-quantum/ml-kem.js'; k.keygen();\n",
                         encoding="utf-8")
            self.assertEqual(calls(p), {"ml-kem", "sha3-256", "ecdsa", "sha256"})
            p.write_text("import { ml_kem768 } from 'wrong-package'; ml_kem768.keygen();\n"
                         "const x = 'ml_dsa65.keygen()'; /* crypto.subtle.generateKey('RSA') */\n"
                         "foo('RSA'); crypto.subtle.digest('RSA', data);\n"
                         "import * as c from 'node:crypto'; c.createHash('sha256' + suffix);\n"
                         "const z = /STOP/; c.createHash('sha256');", encoding="utf-8")
            self.assertEqual(calls(p), {"unknown"})
            p.write_text("import * as crypto from 'node:crypto';\n"
                         "unrelated.crypto.generateKeyPairSync('rsa');\n"
                         "import { ml_kem768 } from '@noble/post-quantum/ml-kem.js'; ml_kem768.sign(msg);\n",
                         encoding="utf-8")
            self.assertEqual(calls(p), set())
            p.write_text("import * as crypto from 'node:crypto';\n"
                         "function sample(crypto) { crypto.generateKeyPairSync('rsa'); }\n", encoding="utf-8")
            self.assertEqual(calls(p), set())
