import json
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch
from cipherrose import website, feedback, picker


class Web(unittest.TestCase):
    def test_authorized_form_only(self):
        self.assertEqual(website.target("mysite.org/p#pricing"), ("mysite.org","/p","pricing"))
        for url in ("http://mysite.org","https://user:pwd@mysite.org","https://example.org:8443",
                    "127.0.0.1", "localhost", "server.local", "[::1]", "//evil.org", "mysite.org/?token=bad",
                    "https://mysite.org/%0d%0a", "https://mysite.org/a\nb","anything\\test.org", "abc.org/#bad#id"):
            with self.subTest(url=url),self.assertRaises(ValueError):
                website.target(url)

    def test_special_or_mixed_addresses_never_connect(self):
        public = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8",443))
        for bad in ((socket.AF_INET,("127.0.0.1",443)),(socket.AF_INET,("224.0.0.2",443)),
                    (socket.AF_INET6,("::ffff:127.0.0.1",443,0,0)),(socket.AF_INET,("169.254.1.1",443))):
            rows = [public,(bad[0],socket.SOCK_STREAM,6,"",bad[1])]
            with patch.object(socket,"getaddrinfo",return_value=rows),patch.object(socket,"socket") as connect, self.assertRaises(ValueError):
                website._fetch("mysite.org","/")
            connect.assert_not_called()

    def test_status_information_and_no_redirect_follow(self):
        with patch.object(website,"_fetch",return_value=(302,"TLSv1.3",2000000000,None)) as fetch:
            e = website.analyze_website("mysite.org/#offer")
            fetch.assert_called_once_with("mysite.org","/")
            self.assertTrue(any("302" in f["title"] for f in e["findings"]))
            self.assertFalse(any("title not found" in f["title"].lower() for f in e["findings"]))

    def test_selected_fragment_visit_and_feedback_without_body_or_address_secrets(self):
        data = b'<html lang="en"><title>PRIVATE_PAGE_TEXT</title><img src="a"><h1>Hello</h1><a href="#one">Next</a><a name="one"></a>'
        with TemporaryDirectory() as td,patch.object(website,"_fetch",return_value=(200,"TLSv1.3",2000000000,data)) as fetch:
            path, report = feedback.run_feedback(Path(td)/"report",url="mysite.org/private-route#no-such-section")
            fetch.assert_called_once_with("mysite.org","/private-route")
            html = path.read_text(encoding="utf-8")
            from cipherrose.brand import REPORT_CSS
            self.assertIn(REPORT_CSS, html)
            self.assertIn("@media print", html)
            self.assertIn("Requested section not found",html)
            self.assertIn("missing an alt attribute",html)
            self.assertIn("Content-Security-Policy",html)
            self.assertTrue((path.parent/"FEEDBACK-COMPLETE").is_file())
            for secret in ("private-route","PRIVATE_PAGE_TEXT","no-such-section"):
                self.assertNotIn(secret,str(report))
                self.assertNotIn(secret,html)
            self.assertEqual(json.loads((path.parent/"feedback.json").read_bytes()),report)
            with self.assertRaises(ValueError):
                feedback.run_feedback(path.parent,url="mysite.org")
            self.assertEqual(fetch.call_count,1)

    def test_large_and_nonhtml_or_early_failure_not_clean(self):
        with patch.object(website,"_fetch",return_value=(200,"TLSv1.3",2000000000,b'x'*(website.LIMIT+1))):
            fs = website.analyze_website("mysite.org/#missing")["findings"]
            self.assertIn("Partial page only",[f["title"] for f in fs])
            self.assertFalse(any(f["level"]=="review" for f in fs))
        with patch.object(website,"_fetch",return_value=(200,"TLSv1.3",2000000000,None)):
            self.assertIn("structure not inspected",str(website.analyze_website("mysite.org")))
        with TemporaryDirectory() as td,patch.object(website,"_fetch",side_effect=TimeoutError):
            with self.assertRaises(ValueError):
                feedback.run_feedback(Path(td)/"unwritten",url="mysite.org")
            self.assertEqual(list(Path(td).iterdir()),[])

    def test_code_selection_is_local_and_line_feedback_is_actionable(self):
        with TemporaryDirectory() as td,patch.object(website,"_fetch") as fetch:
            p = Path(td)/"private-customer-project.py"
            p.write_text("def sample(items=[]):\n    return items\n",encoding="utf8")
            path,r = feedback.run_feedback(Path(td)/"checked",code=[p])
            self.assertTrue(any(f.get("line")==1 and f["level"]=="review" for f in r["inputs"][0]["findings"]))
            self.assertNotIn(p.name,path.read_text(encoding="utf8"))
            self.assertNotIn("def sample",path.read_text(encoding="utf8"))
            with self.assertRaises(ValueError):
                feedback.run_feedback(Path(td)/"twice",code=[p,p])
            fetch.assert_not_called()


class Desktop(unittest.TestCase):
    def test_primary_buttons_deliver_real_local_feedback(self):
        import tkinter as tk
        root=tk.Tk(useTk=False)
        try:
            root.loadtk()
        except tk.TclError:
            self.skipTest("No GUI on this host")
        root.withdraw()
        self.addCleanup(root.destroy)
        ui=picker.build_ui(root)
        def wait_ready():
            deadline=time.monotonic()+8
            while ui["feedback"].instate(["disabled"]) and time.monotonic()<deadline:
                root.update()
                time.sleep(.01)
            self.assertTrue(ui["feedback"].instate(["!disabled"]),ui["feedback_status"].get())
        with TemporaryDirectory() as td,patch("webbrowser.open",return_value=True) as browse:
            sample=Path(td)/"sample.py"
            sample.write_text("def f(x=[]): return x\n",encoding="utf8")
            with patch("cipherrose.frontdesk.new_output",return_value=Path(td)/"source"),patch("tkinter.filedialog.askopenfilenames",return_value=(str(sample),)):
                ui["code"].invoke()
                wait_ready()
                self.assertIn("Mutable argument default",ui["feedback_status"].get())
            ui["url"].insert(0,"mysite.org/#here")
            with patch("cipherrose.frontdesk.new_output",return_value=Path(td)/"page"),patch.object(website,"_fetch",return_value=(200,"TLSv1.3",2000000000,b'<html><h1 id="here">Hi</h1></html>')):
                ui["website"].invoke()
                wait_ready()
            browse.assert_not_called()
            ui["feedback"].invoke()
            browse.assert_called_once_with((Path(td)/"page"/"index.html").as_uri(),new=2)
            self.assertFalse(root.winfo_viewable())
