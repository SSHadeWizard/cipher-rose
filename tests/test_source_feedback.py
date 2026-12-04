import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cipherrose.source_feedback import analyze_source


class SourceFeedbackTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)

    def file(self, data, name="fixture.py"):
        path = self.root / name
        if isinstance(data, bytes):
            path.write_bytes(data)
        else:
            path.write_text(data, encoding="utf-8")
        return path

    def test_python_observations_with_line_evidence_no_import_or_execution(self):
        sentinel = self.root / "must-never-exist"
        text = ("import no_such_PRIVATE_module\nimport hashlib\n"
                "def f(x=[]):\n    try:\n        return x\n"
                "    except Exception:\n        pass\n"
                f"open({str(sentinel)!r}, 'w')\n")
        src = self.file(text, "PRIVATE-project-010.py")
        with patch("socket.socket", side_effect=AssertionError), patch("subprocess.Popen", side_effect=AssertionError):
            r = analyze_source(src)
        self.assertFalse(sentinel.exists())
        self.assertEqual(r["kind"], "python")
        mapping = {f["title"]: f.get("line") for f in r["findings"]}
        self.assertEqual(mapping["Mutable argument default"], 3)
        self.assertEqual(mapping["Broad exception handler"], 6)
        self.assertEqual(mapping["Cryptography-related import declared"], 2)
        self.assertNotIn("PRIVATE", json.dumps(r))
        self.assertNotIn(sentinel.name, json.dumps(r))

    def test_syntax_not_echoing_source_error_or_path(self):
        private = "PRIVATE_CARDD_PIPELINE_SOURCE"
        std = io.StringIO()
        with contextlib.redirect_stderr(std), contextlib.redirect_stdout(std):
            r = analyze_source(self.file(f"x = 1\nif {private} print(0)\n"))
        self.assertEqual(r["findings"][0]["level"], "review")
        self.assertEqual(r["findings"][0]["line"], 2)
        self.assertNotIn(private, json.dumps(r))
        self.assertEqual(std.getvalue(), "")

    def test_python_false_signals_and_environment_reference(self):
        r = analyze_source(self.file("import os\napi_key = os.getenv('APP_API_KEY')\n"
                                     "def f(x=(1,)): return 'except Exception'\n"))
        self.assertFalse(any(f["level"] == "review" for f in r["findings"]))
        self.assertEqual(r["findings"][-1]["title"], "No selected Python patterns observed")

    def test_js_family_evidence_only_not_comments_or_literals(self):
        for ext in ["js", "jsx", "ts", "tsx", "mjs", "cts"]:
            with self.subTest(ext=ext):
                r = analyze_source(self.file(
                    "// console.log('untrusted')\nconst fake = 'catch {}';\n"
                    "/* crypto.subtle */\nconsole.log('PRIVATE_MARKER');\n"
                    "try { call() } catch (error) {}\ncrypto.subtle.digest(algo, data);",
                    f"PRIVATE_FILE.{ext}"))
                pairs = [(f["line"], f["title"]) for f in r["findings"]]
                self.assertEqual(pairs, [(4, "Console logging call pattern"), (5, "Empty catch block pattern"), (6, "Web Crypto interface reference")])
                self.assertNotIn("PRIVATE", json.dumps(r))
                self.assertIn("not a parser", " ".join(r["limitations"]))

    def test_js_partial_never_calls_regex_template_or_jsx_text_code(self):
        for expr in ["const x = /console.log()/;", "const x = `console.log()`;", "const x = <p>console.log()</p>;", "/* console.log()"]:
            with self.subTest(expr=expr):
                r = analyze_source(self.file(expr, "fixture.tsx"))
                self.assertEqual([f["title"] for f in r["findings"]], ["Partial token review"])

    def test_caps_and_complexity(self):
        r = analyze_source(self.file("console.log('one');\n" * 32, "fixture.js"))
        self.assertEqual(len(r["findings"]), 24)
        self.assertIn("24", r["limitations"][-1])
        for text in ["x=" + "("*64 + "0" + ")"*64, "y" * 2001, "x\n" * 3001, b"x" * (128*1024 + 1)]:
            with self.assertRaises(ValueError):
                analyze_source(self.file(text))

    def test_typed_hook_resumes_after_nested_multiline_type(self):
        src = ("const ref = React.useRef<UI.Ref<typeof Node>>(null);\n"
               "const [rows, setRows] = useState<\n"
               "  Array<{ note?: string; tag: 'a' | 'b' }> | null\n"
               ">(null);\n"
               "try { read() } catch (err) {}\n"
               "console.log(1);\ncrypto.subtle;\n")
        for ext in ("ts", "tsx", "mts", "cts"):
            with self.subTest(ext=ext):
                r = analyze_source(self.file(src, "fixture." + ext))
                self.assertEqual([(f["title"], f["line"]) for f in r["findings"]],
                                 [("Empty catch block pattern", 5), ("Console logging call pattern", 6),
                                  ("Web Crypto interface reference", 7)])
        controlled = analyze_source(Path(__file__).resolve().parent / "fixtures" / "typed-controls.tsx")
        self.assertEqual([(f["title"], f["line"]) for f in controlled["findings"]],
                         [("Console logging call pattern", 6), ("Empty catch block pattern", 7),
                          ("Web Crypto interface reference", 8), ("Partial token review", 9)])

    def test_hook_type_and_jsx_content_do_not_emit_findings(self):
        text = ("const x = useState<'console.log()' | crypto.subtle | 'catch {}'>(null);\n"
                "// console.log('comment');\nconst y = 'crypto.subtle';\n"
                "const z = <Label>(console.log())</Label>;\nconsole.log('after');")
        r = analyze_source(self.file(text, "fixture.tsx"))
        self.assertEqual([(f["title"], f["line"]) for f in r["findings"]], [("Partial token review", 4)])
        self.assertIn("line 4 of 5", r["limitations"][-1])

    def test_hook_gate_rejects_other_contexts_and_unsupported_or_incomplete_types(self):
        for expr in ("const v = <Label>(console.log(1))</Label>;", "const v = other<T>(1);",
                     "return useState<T>(1);", "const v = useState<T>; ", "const v = useRef<T(>(1);",
                     "const v = useState<A<B<C<D<E<F<G<H<I<J<K>>>>>>>>>>>(1);",
                     "const v = useState<" + "x"*520 + ">(1);",
                     "const v = useState<A | >(1);", "const v = useRef<{x: X y: Y}>(1);",
                     "const v = useState<T /* type */ >(1);", "const v = useState<'unfinished>(1);"):
            with self.subTest(expr=expr[:40]):
                r = analyze_source(self.file(expr + "\nconsole.log(1);", "fixture.tsx"))
                self.assertEqual([(f["title"], f["line"]) for f in r["findings"]], [("Partial token review", 1)])
        for ext in ("js", "jsx"):
            r = analyze_source(self.file("const v = useState<T>(1);\nconsole.log(1);", "fixture." + ext))
            self.assertEqual(r["findings"][0]["title"], "Partial token review")

    def test_partial_notice_survives_full_finding_budget(self):
        text = "console.log(1);\n" * 24 + "const v = <Label>ignored</Label>;\n"
        r = analyze_source(self.file(text, "fixture.tsx"))
        self.assertEqual(len(r["findings"]), 24)
        self.assertTrue(any("line 25 of 25" in note for note in r["limitations"]))

    def test_refusal_never_echoes_input_and_no_raw_credential_export(self):
        for val, name in [(b"a\0b","a.py"), (b"\xff","a.js"), ("x=1","secret.py"), ("a","bad.pem"),
                          ("AUTH_TOKEN = 'PRIVATE_fixture-only'","a.py"), ("'apiKey': 'PRIVATE_value'","a.ts"),
                          ("OPENAI_API_KEY='PRIVATE_very_fake'","a.py"), ("# -----BEGIN RSA PRIVATE KEY-----", "a.py"),
                          ("x='ghp_"+"A"*28+"'", "a.py"), ("# Bearer PRIVATE_not_real", "a.py")]:
            with self.subTest(name=name):
                with self.assertRaises(ValueError) as exc:
                    analyze_source(self.file(val, name))
                self.assertNotIn("PRIVATE",str(exc.exception))
                self.assertNotIn(str(self.root), str(exc.exception))

    def test_paths_and_hardlinks_fail_closed(self):
        path = self.file("x=1")
        hard = self.root / "alias.py"
        try:
            os.link(path, hard)
        except OSError:
            self.skipTest("Hardlinks are unavailable here")
        for target in [path, hard, self.root / "part" / ".." / path.name, self.root / "missing.py"]:
            with self.assertRaises(ValueError) as exc:
                analyze_source(target)
            self.assertNotIn(str(self.root), str(exc.exception))
