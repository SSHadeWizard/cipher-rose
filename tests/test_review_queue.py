"""All files, declarations and people represented here are synthetic."""
import hashlib
import io
import json
import socket
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from cipherrose.review_queue import main, run_queue


class QueueTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home=Path(tmp.name)
        self.stage=self.home/"example-private"
        self.src=self.stage/"example-app"
        self.src.mkdir(parents=True)
        self.q=self.stage/"review-queue.json"
        self.man=self.src/"package.json"
        self.cert=self.src/"leaf.certmeta.json"
        self.proj=[{"id":"project-01","inputs":[
          {"id":"input-01","kind":"manifest","path":"example-app/package.json"},
          {"id":"input-02","kind":"certificate","path":"example-app/leaf.certmeta.json"}]}]
        self.writeq()
        self.deps({"node-forge":"1.3.1","expo-crypto":"^58.0.8"})
        self.cert.write_text('{"schema":1,"public_key_algorithm":"RSA","not_after":"2026-12-05"}',encoding="utf-8")

    def writeq(self):
        self.q.write_text(json.dumps({"schema":1,"projects":self.proj}),encoding="utf-8")

    def deps(self,deps):
        self.man.write_text(json.dumps({"name":"FAKE-PRIVATE-PROJECT","dependencies":deps}),encoding="utf-8")

    def runq(self,name,**kwargs):
        folder=self.home/name
        path=run_queue(self.q,folder,**kwargs)
        self.assertEqual(path,folder/"index.html")
        return folder,json.loads((folder/"review.json").read_bytes())

    def test_first_run_independent_projects_offline_then_no_change(self):
        self.proj.append({"id":"project-02","inputs":[self.proj[0]["inputs"].pop()]})
        self.proj[-1]["inputs"][0]["id"]="input-01"
        self.writeq()
        with patch.object(socket,"socket",side_effect=AssertionError("socket attempted")), \
             patch.object(socket,"getaddrinfo",side_effect=AssertionError("DNS attempted")):
            one,a=self.runq("baseline")
            two,b=self.runq("next",baseline=one)
        self.assertEqual(a["status"],"baseline created")
        self.assertEqual(b["status"],"no comparable changes")
        self.assertEqual(b["projects"]["project-02"]["observations"],1)
        self.assertEqual(b["changes"],[])
        for f in (one,two):
            from cipherrose.brand import REPORT_CSS
            self.assertIn(REPORT_CSS,(f/"index.html").read_text("utf-8"))
            self.assertTrue((f/"QUEUE-COMPLETE").is_file())
            self.assertTrue((f/"project-02"/"COMPLETE").is_file())
            self.assertTrue((f/"project-01"/"index.html").is_file())
            public=b"\n".join(p.read_bytes() for p in f.rglob("*") if p.is_file())
            for secret in (b"FAKE-PRIVATE-PROJECT",b"example-app",str(self.home).encode()):
                self.assertNotIn(secret,public)

    def test_change_added_removed_and_lost_certainty(self):
        first,_=self.runq("first")
        self.deps({"node-forge":"^2.0.0","expo-secure-store":"58.0.3"})
        _,second=self.runq("second",baseline=first)
        changes=[(c["item"],c["event"],c["field"]) for c in second["changes"]]
        self.assertIn(("direct:node-forge","detail now unknown","version"),changes)
        self.assertIn(("direct:expo-crypto","declaration no longer in export",None),changes)
        self.assertIn(("direct:expo-secure-store","declaration added",None),changes)
        self.assertEqual(len(changes),3)

    def test_known_change_newly_known_and_unchanged_reordering(self):
        one,_=self.runq("one")
        self.proj[0]["inputs"].reverse()
        self.writeq()
        self.deps({"expo-crypto":"58.0.8","node-forge":"1.3.2"})
        two,res=self.runq("two",baseline=one)
        self.assertEqual(res["counts"],{"declared value changed":1,"detail now known":1})
        _,same=self.runq("three",baseline=two)
        self.assertFalse(same["changes"])

    def test_date_only_finding_is_not_a_declaration_change(self):
        old,_=self.runq("first",as_of="2026-12-04")
        _,r=self.runq("after",baseline=old,as_of="2026-12-06")
        self.assertEqual(r["counts"],{"review finding changed":1})

    def test_unchanged_unknowns_and_unknown_packages_are_not_claimed(self):
        self.deps({"unlisted-example":"3.0.0","expo-crypto":"^1.0.0"})
        old,_=self.runq("first")
        self.deps({"another-private-name":"0.1.0","expo-crypto":"^2.0.0"})
        _,r=self.runq("after",baseline=old)
        self.assertEqual(r["changes"],[])

    def test_mismatched_project_or_path_blocks_before_creating_output(self):
        baseline,_=self.runq("good")
        self.cert.rename(self.src/"renamed.certmeta.json")
        self.proj[0]["inputs"][1]["path"]="example-app/renamed.certmeta.json"
        self.writeq()
        with self.assertRaises(ValueError):
            self.runq("blocked",baseline=baseline)
        self.assertFalse((self.home/"blocked").exists())

    def test_baseline_integrity_and_schema_do_not_reflect_private_prior_data(self):
        baseline,_=self.runq("good")
        state=baseline/"queue-state.json"
        mark=baseline/"QUEUE-COMPLETE"
        original=json.loads(state.read_bytes())
        sentinel="PRIVATE_INLINE_ABC0987"
        for attempt,mode in enumerate(("mismatch","missing-marker","fake-item","changed-engine","changed-catalog")):
            data=json.loads(json.dumps(original))
            if mode=="fake-item":
                (data["projects"]["project-01"]["input-01"]["items"])[sentinel]={}
            if mode=="changed-engine":data["engine"]=sentinel
            if mode=="changed-catalog":data["catalog"]=sentinel
            raw=json.dumps(data).encode()
            state.write_bytes(raw)
            if mode=="missing-marker": mark.unlink()
            else: mark.write_bytes(b"cipher-rose.queue/1\n"+(b"0"*64 if mode=="mismatch" else hashlib.sha256(raw).hexdigest().encode())+b"\n")
            out=self.home/f"bad-{attempt}"
            err=io.StringIO()
            with redirect_stderr(err):
                self.assertEqual(main(["--queue",str(self.q),"--out",str(out),"--baseline",str(baseline)]),2)
            self.assertNotIn(sentinel,err.getvalue())
            self.assertFalse(out.exists())

    def test_traversal_unc_absolute_and_unselected_files_not_accepted(self):
        for n,p in enumerate(("../package.json","/package.json","\\\\untrusted\\package.json","C:/example/package.json",
                              "https://example.invalid/package.json",".private/package.json","example-app/unrelated.js")):
            self.proj[0]["inputs"][0]["path"]=p
            self.writeq()
            with self.subTest(path=p), self.assertRaises((ValueError,OSError)):
                self.runq(f"bad-{n}")
            self.assertFalse((self.home/f"bad-{n}").exists())

    def test_input_duplicate_invalid_date_and_no_write_into_evidence_tree(self):
        with self.assertRaises(ValueError):
            run_queue(self.q,self.stage/"output")
        self.assertFalse((self.stage/"output").exists())
        with self.assertRaises(ValueError):
            self.runq("bad-date",as_of="2000-01-01")
        self.proj[0]["inputs"][1].update(kind="manifest",path="example-app/package.json")
        self.writeq()
        with self.assertRaises(ValueError):
            self.runq("duplicate")
        self.assertFalse((self.home/"duplicate").exists())

    def test_no_overwrite_or_partial_completion_marker(self):
        old,_=self.runq("old")
        existing=(old/"review.json").read_bytes()
        with self.assertRaises(ValueError):
            self.runq("old")
        self.assertEqual(existing,(old/"review.json").read_bytes())
        normal=Path.open
        def fail_one(path,*args,**kw):
            if path.parent.name=="partial" and path.name=="review.json":
                raise OSError("simulated interruption")
            return normal(path,*args,**kw)
        with patch.object(Path,"open",fail_one),self.assertRaises(OSError):
            self.runq("partial")
        self.assertFalse((self.home/"partial"/"QUEUE-COMPLETE").exists())

    def test_bundled_synthetic_example_and_cli(self):
        folder=self.home/"example-report"
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["--out",str(folder)]),0)
        self.assertEqual(json.loads((folder/"review.json").read_bytes())["projects"]["project-01"]["inputs"],2)
