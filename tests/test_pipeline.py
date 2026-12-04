"""Synthetic unit and CLI integration checks; no listener, provider, real files or services."""
import copy
from datetime import date, timedelta
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from cipherrose.assess import evaluate
from cipherrose.files import ROOT, catalog
from cipherrose.importers import parse_document
from cipherrose.reporting import outputs


SNAPSHOT, DIGEST = catalog()
DAY = date.fromisoformat(SNAPSHOT["verified_on"])


def evidence(kind, doc):
    return (kind, parse_document(kind, json.dumps(doc).encode("utf-8")))


def assess(*sources, when=DAY):
    return evaluate(list(sources), SNAPSHOT, DIGEST, when)


class AssessmentRules(unittest.TestCase):
    def test_pq_library_is_a_declaration_not_runtime_or_readiness(self):
        r = assess(evidence("manifest", {"dependencies": {"@noble/post-quantum": "1.0.0"}}))
        row, = r["observations"]
        self.assertEqual([f["code"] for f in row["findings"]], ["DEP-DECL"])
        self.assertFalse(row["checks"]["independent runtime or peer evidence"])
        self.assertEqual(r["readiness"]["deployment_status"], "not demonstrated")
        self.assertEqual((row["observed"], row["possible"]), (2, 3))
        self.assertEqual(r["readiness"]["evidence_percent"], 66)

    def test_mixed_certificate_tracks_subject_and_issuer_separately(self):
        r = assess(evidence("certificate", {"schema":1, "public_key_algorithm":"ML-DSA-65",
                                           "signature_algorithm":"sha256WithRSAEncryption"}))
        row, = r["observations"]
        findings = {f["code"]:f for f in row["findings"]}
        self.assertEqual(findings["ALG-PQC-algorithm"]["reference"], "fips204")
        self.assertEqual(findings["ALG-CLASSICAL-signature_algorithm"]["basis"], "inferred")
        self.assertEqual(set(r["references"]), {f["reference"] for f in findings.values()})
        self.assertEqual(row["evidence"]["signature_hash"], "sha256")
        self.assertEqual(r["readiness"]["deployment_status"], "not demonstrated")

    def test_missing_data_is_not_a_pass(self):
        r = assess(evidence("manifest", {"name":"fixture", "dependencies":{"unlisted":"1.0.0"}}))
        self.assertEqual(r["observations"], [])
        self.assertEqual(r["readiness"]["unmatched_inputs"], 1)
        self.assertIsNone(r["readiness"]["evidence_percent"])
        self.assertEqual(r["readiness"]["evidence_checks_possible"], 0)
        self.assertIn("not demonstrated", outputs(r)["report.txt"])

    def test_unknown_named_algorithm_never_claimed_to_be_pqc(self):
        r = assess(evidence("certificate", {"schema":1, "public_key_algorithm":"fixture-unregistered"}))
        row, = r["observations"]
        self.assertEqual(row["evidence"]["algorithm"], "unknown")
        self.assertTrue(row["findings"])
        self.assertTrue(all(f["basis"] == "unknown" for f in row["findings"]))
        self.assertFalse(row["observed"])

    def test_expiration_day_is_unknown_without_time(self):
        cert = evidence("certificate", {"schema":1,"public_key_algorithm":"RSA","not_after":DAY.isoformat()})
        for shift, expected in ((-1,set()),(0,{"CERT-END-DAY"}),(1,{"CERT-END"})):
            with self.subTest(shift=shift):
                r = assess(cert, when=DAY+timedelta(days=shift))
                expiry = [f for f in r["observations"][0]["findings"] if f["code"].startswith("CERT-END")]
                self.assertEqual({f["code"] for f in expiry}, expected)
                if shift == 0:
                    self.assertEqual(expiry[0]["basis"], "unknown")

    def test_report_catalog_provenance_resolves_to_local_snapshot(self):
        r = assess(evidence("configuration", {"schema":1,"protocol":"TLS1.3","vendor":"OpenSSL"}))
        self.assertEqual(r["schema"], "cipher-rose.report/1")
        self.assertEqual(r["evaluation_date"], DAY.isoformat())
        self.assertEqual(r["catalog"]["sha256"], sha256((ROOT/"knowledge"/"standards-v2.json").read_bytes()).hexdigest())
        self.assertEqual(r["catalog"]["version"], SNAPSHOT["version"])
        self.assertEqual(r["catalog"]["verified_on"], SNAPSHOT["verified_on"])
        declared = {s["id"]:s["url"] for s in SNAPSHOT["sources"]}
        self.assertIn("rfc10024", r["references"])
        self.assertEqual(r["references"], {k:declared[k] for k in r["references"]})
        self.assertEqual(json.loads(outputs(r)["report.json"]), r)

    def test_render_html_encodes_text_and_has_no_remote_assets(self):
        src = evidence("manifest", {"dependencies":{"jose":"1.0.0"}})
        r = copy.deepcopy(assess(src))
        # Rendering defense independent of importer's closed vocabularies.
        r["observations"][0]["evidence"]["library"] = 'Fixture <sample> "A&B"'
        markup = outputs(r)["index.html"]
        self.assertIn('Fixture &lt;sample&gt; &quot;A&amp;B&quot;', markup)
        self.assertNotIn("<sample>", markup)
        self.assertIn("default-src 'none'", markup)
        self.assertNotIn("<script", markup.lower())


class PipelineCLI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="cipher-rose-fixture-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def cli(self, *args):
        return subprocess.run([sys.executable, "-B", "-m", "cipherrose", *map(str,args)],
                              cwd=ROOT, capture_output=True, text=True, timeout=15, check=False)

    def write(self, filename, obj):
        p = self.root / filename
        p.write_bytes(obj if isinstance(obj,bytes) else json.dumps(obj).encode("utf-8"))
        return p

    def test_two_demo_runs_are_byte_identical_and_complete(self):
        a, b = self.root/"a", self.root/"b"
        self.assertEqual(self.cli("demo","--out",a).returncode, 0)
        self.assertEqual(self.cli("demo","--out",b,"--as-of",DAY.isoformat()).returncode, 0)
        files = {p.name for p in a.iterdir()}
        self.assertEqual(files, {"report.json","report.txt","index.html","COMPLETE"})
        for name in files:
            with self.subTest(name=name):
                self.assertEqual((a/name).read_bytes(), (b/name).read_bytes())
        self.assertEqual((a/"COMPLETE").read_text().strip(), "cipher-rose.report/1")
        r = json.loads((a/"report.json").read_text(encoding="utf-8"))
        self.assertEqual(len(r["sources"]), 4)
        self.assertEqual(len(r["observations"]), 5)

    def test_only_requested_inputs_examined_no_private_names_in_outputs(self):
        source = self.root/"synthetic-private-tenant"; source.mkdir()
        manifest = source/"package.json"
        manifest.write_text('{"name":"private-fixture-title","description":"private-fixture-text","dependencies":{"jose":"1.2.3","private-fixture-library":"1.0.0"}}',encoding="utf-8")
        self.write("decoy.certmeta.json", b"intentionally invalid; not an input")
        original = manifest.read_bytes()
        out = self.root/"report"
        p = self.cli("assess","--manifest",manifest,"--out",out)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(manifest.read_bytes(), original)
        rendered = "".join((out/n).read_text(encoding="utf-8") for n in ("report.json","index.html","report.txt")) + p.stdout + p.stderr
        for excluded in (str(self.root), "private-fixture", "synthetic-private-tenant", "decoy.certmeta.json"):
            self.assertNotIn(excluded, rendered)
        r = json.loads((out/"report.json").read_text(encoding="utf-8"))
        self.assertEqual(len(r["sources"]), 1)
        only = r["sources"][0]
        self.assertEqual((only["id"], only["type"], only["observations"]), ("input-01","manifest",1))
        self.assertEqual(r["observations"][0]["evidence"]["library"], "jose")
        same = assess(evidence("manifest", {"name":"different-name","dependencies":{"jose":"1.2.3"}}))
        self.assertEqual(only["projection_sha256"], same["sources"][0]["projection_sha256"])
        self.assertNotEqual(only["projection_sha256"], sha256(original).hexdigest())

    def test_rejected_raw_material_has_no_output_or_value_in_diagnostic(self):
        for i,(kind,name,obj) in enumerate((
            ("certificate","example.pem",b"synthetic marker, no real key"),
            ("certificate","example.certmeta.json",b"-----BEGIN PRIVATE KEY-----\nSYNTHETIC_CANARY\n"),
            ("manifest","package.json",{"name":"demo","config":{"api_key":"SYNTHETIC_CANARY"}}),
        )):
            with self.subTest(i=i):
                f = self.write(name,obj); out = self.root/f"no-{i}"
                p = self.cli("assess","--"+kind,f,"--out",out)
                self.assertNotEqual(p.returncode, 0)
                self.assertFalse(out.exists())
                self.assertNotIn("SYNTHETIC_CANARY", p.stderr+p.stdout)
                self.assertNotIn(str(f), p.stderr+p.stdout)

    def test_cli_rejects_invalid_or_predating_dates_before_creating_output(self):
        for i,day in enumerate(("2026-02-30", "not a date", "20990101", (DAY-timedelta(days=1)).isoformat())):
            with self.subTest(day=day):
                dest = self.root/f"bad-{i}"
                p = self.cli("demo","--out",dest,"--as-of",day)
                self.assertNotEqual(p.returncode,0)
                self.assertFalse(dest.exists())

    def test_never_overwrites_existing_directory(self):
        dest = self.root/"existing"; dest.mkdir()
        f = dest/"report.json"; f.write_bytes(b"fixture-original")
        self.assertNotEqual(self.cli("demo","--out",dest).returncode, 0)
        self.assertEqual(f.read_bytes(),b"fixture-original")
        self.assertEqual({p.name for p in dest.iterdir()}, {"report.json"})

    def test_missing_or_duplicate_inputs_fail_without_partial_results(self):
        src = self.write("package.json",{"dependencies":{"jose":"1.0.0"}})
        for i,args in enumerate(([], ["--manifest",self.root/"missing"/"package.json"],
                                  ["--manifest",src,"--manifest",src])):
            with self.subTest(i=i):
                dest = self.root/f"invalid-{i}"
                result = self.cli("assess",*args,"--out",dest)
                self.assertNotEqual(result.returncode,0)
                self.assertFalse(dest.exists())
                self.assertNotIn(str(self.root),result.stderr)

    def test_hardlinked_inputs_do_not_count_twice(self):
        f = self.write("one.certmeta.json",{"schema":1,"public_key_algorithm":"RSA"})
        other = self.root/"two.certmeta.json"
        try:
            os.link(f, other)
        except (NotImplementedError,OSError) as exc:
            self.skipTest("local hard link unavailable ("+type(exc).__name__+")")
        dest = self.root/"out"
        self.assertNotEqual(self.cli("assess","--certificate",f,"--certificate",other,"--out",dest).returncode,0)
        self.assertFalse(dest.exists())

    def test_symlink_as_input_or_parent_refused_if_supported(self):
        safe = self.root/"real"; safe.mkdir()
        f = safe/"package.json"; f.write_text('{"name":"fixture"}',encoding="utf-8")
        alias = self.root/"link"
        try:
            alias.symlink_to(safe, target_is_directory=True)
        except (NotImplementedError,OSError) as exc:
            self.skipTest("local directory symlink unavailable ("+type(exc).__name__+")")
        dest = self.root/"out"
        self.assertNotEqual(self.cli("assess","--manifest",alias/"package.json","--out",dest).returncode,0)
        self.assertFalse(dest.exists())
        other = self.root/"alias"
        other.mkdir()
        direct = other/"package.json"; direct.symlink_to(f)
        self.assertNotEqual(self.cli("assess","--manifest",direct,"--out",dest).returncode,0)
        self.assertFalse(dest.exists())

    @unittest.skipUnless(os.name == "nt", "NTFS directory junction is Windows-specific")
    def test_windows_junction_parent_refused_without_visiting_target(self):
        import _winapi
        inside = self.root/"documents"; inside.mkdir()
        (inside/"package.json").write_bytes(b'{"name":"fixture"}')
        alias = self.root/"junction"
        try:
            _winapi.CreateJunction(str(inside), str(alias))
        except (OSError,AttributeError) as exc:
            self.skipTest("junction creation unavailable ("+type(exc).__name__+")")
        try:
            out = self.root/"out"
            self.assertNotEqual(self.cli("assess","--manifest",alias/"package.json","--out",out).returncode,0)
            self.assertFalse(out.exists())
            self.assertNotEqual(self.cli("demo","--out",alias/"generated").returncode,0)
            self.assertFalse((inside/"generated").exists())
        finally:
            alias.rmdir()
