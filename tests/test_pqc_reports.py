import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import date
from pathlib import Path
from unittest.mock import patch

from cipherrose.__main__ import main
from cipherrose.files import ROOT, catalog
from cipherrose.assess import evaluate
from cipherrose.feedback import run_feedback
from cipherrose.pqc_summary import LABELS, summarize


class PqcReportTests(unittest.TestCase):
    def test_demo_matches_json_golden_and_counts_explain_themselves(self):
        golden = json.loads((ROOT/"example-report/report.json").read_bytes())
        with tempfile.TemporaryDirectory() as td, redirect_stdout(io.StringIO()):
            folder = Path(td)/"report"
            self.assertEqual(main(["demo", "--out", str(folder)]), 0)
            r = json.loads((folder/"report.json").read_bytes())
            self.assertEqual(r, golden)
            findings = [f for row in r["observations"] for f in row["findings"]]
            self.assertTrue(all(f["pqc_status"] in LABELS for f in findings))
            expected = {label:sum(f["pqc_relevant"] and f["pqc_status"] == label for f in findings)
                        for label in LABELS}
            self.assertEqual(r["post_quantum_summary"]["counts"], expected)
            self.assertEqual(list(expected.values()), [3,3,1,3,2])
            self.assertEqual([(x["file"], x["vulnerable_findings"]) for x in r["post_quantum_summary"]["top_files"]],
                             [("legacy.certmeta.json", 2), ("mixed.certmeta.json", 1)])
            for file in ("index.html", "report.txt"):
                text = (folder/file).read_text("utf-8")
                self.assertLess(text.index("Post-quantum summary"), text.index("input-01"))
                self.assertIn("consider aes-256", text.lower())
            self.assertEqual((folder/"COMPLETE").read_bytes(), b"cipher-rose.report/1\n")

    def test_v1_unchanged_and_selectable(self):
        legacy, digest = catalog(1)
        self.assertEqual(digest, "3b05ee744d4eafa350053c0b73368de194e13c2da23f8081ec1b52eb19528b11")
        self.assertEqual(legacy["schema"], 1)
        with tempfile.TemporaryDirectory() as td, redirect_stdout(io.StringIO()):
            folder = Path(td)/"legacy"
            self.assertEqual(main(["assess", "--catalog","1","--certificate",
                                   str(ROOT/"fixtures/synthetic/legacy.certmeta.json"),"--out",str(folder)]), 0)
            r = json.loads((folder/"report.json").read_bytes())
            self.assertEqual(r["catalog"]["sha256"], digest)
            self.assertEqual(r["post_quantum_summary"]["counts"]["QUANTUM-VULNERABLE"], 0)
        self.assertEqual(catalog()[0]["schema"], 2)

    def test_private_names_only_on_opt_in_and_hygiene_excluded(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)/"private-client.py"
            src.write_text("from cryptography.hazmat.primitives.asymmetric import rsa\nrsa.generate_private_key()\n")
            for include in (True, False):
                with patch("socket.socket", side_effect=AssertionError("offline only")):
                    html, r = run_feedback(Path(td)/str(include), code=[src], include_filenames=include)
                pq = r["post_quantum_summary"]
                self.assertEqual(pq["counts"]["QUANTUM-VULNERABLE"], 1)
                self.assertEqual(pq["counts"]["UNKNOWN"], 1)  # import, not the syntax check
                self.assertEqual(len(pq["top_files"]), 1)
                self.assertEqual(src.name in json.dumps(r), include)
                for file in (html, html.parent/"feedback.txt"):
                    content = file.read_text("utf-8")
                    self.assertIn("Post-quantum summary", content)
                    self.assertIn("RSA", content)
                    self.assertNotIn(str(src.parent), content)
                self.assertTrue((html.parent/"FEEDBACK-COMPLETE").exists())
                self.assertEqual((html.parent/"COMPLETE").read_bytes(), b"cipher-rose.feedback/1\n")
                for ext in ("json","txt"):
                    self.assertEqual((html.parent/f"report.{ext}").read_bytes(),(html.parent/f"feedback.{ext}").read_bytes())

    def test_feedback_marker_is_last_and_interruption_is_not_complete(self):
        real = Path.open
        with tempfile.TemporaryDirectory() as td:
            for interrupt in (True, False):
                root = Path(td)/str(interrupt)
                created = []
                def check(path, *args, **kwargs):
                    if path.parent == root and "x" in args:
                        created.append(path.name)
                        if interrupt and path.name == "report.txt":
                            raise OSError("simulated interruption")
                    return real(path,*args,**kwargs)
                with patch.object(Path, "open", check):
                    if interrupt:
                        with self.assertRaises(OSError):
                            run_feedback(root, code=[ROOT/"fixtures/pqc/rsa.py"])
                        self.assertFalse((root/"COMPLETE").exists())
                        self.assertFalse((root/"FEEDBACK-COMPLETE").exists())
                    else:
                        run_feedback(root, code=[ROOT/"fixtures/pqc/rsa.py"])
                        self.assertEqual(created[-2:], ["FEEDBACK-COMPLETE","COMPLETE"])

    def test_empty_scope_and_ranking_ties(self):
        kb, digest = catalog()
        self.assertEqual(evaluate([],kb,digest,date.today())["post_quantum_summary"]["counts"],
                         dict.fromkeys(LABELS,0))
        item={"pqc_status":"QUANTUM-VULNERABLE","pqc_relevant":True}
        inputs = [(str(i),str(i),[item],True) for i in range(8,0,-1)]
        result = summarize([("url","example.com",[item]*9,False),*inputs])
        self.assertEqual([r["source"] for r in result["top_files"]],list("12345"))
        self.assertEqual(result["counts"]["QUANTUM-VULNERABLE"], 17)
