import io
import json
import os
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from contextlib import redirect_stderr, redirect_stdout
from cipherrose.__main__ import main
from cipherrose.files import ROOT, checked_path

class OfflineRunTests(unittest.TestCase):
    def test_demo_and_committed_golden_output_with_network_denied(self):
        with tempfile.TemporaryDirectory() as td:
            target = Path(td)/"report"
            with patch.object(socket, "socket", side_effect=AssertionError("network attempted")), \
                 patch.object(socket, "getaddrinfo", side_effect=AssertionError("DNS attempted")), \
                 redirect_stdout(io.StringIO()):
                self.assertEqual(main(["demo","--out",str(target)]),0)
            for name in ("report.json","index.html","report.txt","COMPLETE"):
                with self.subTest(file=name):
                    self.assertEqual((target/name).read_bytes(), (ROOT/"example-report"/name).read_bytes())

    def test_interrupted_write_never_receives_completion_marker(self):
        with tempfile.TemporaryDirectory() as td:
            target = Path(td)/"report"
            normal = Path.open
            def block(path,*a,**kw):
                if path == target/"index.html":
                    raise OSError("synthetic write interruption")
                return normal(path,*a,**kw)
            with patch.object(Path,"open",block), redirect_stderr(io.StringIO()):
                self.assertEqual(main(["demo","--out",str(target)]),2)
            self.assertTrue((target/"report.json").is_file())
            self.assertFalse((target/"COMPLETE").exists())

    @unittest.skipUnless(os.name=="nt","Windows drive syntax only")
    def test_windows_drive_relative_and_stream_refused(self):
        for name in ("C:package.json", "C:\\example\\package.json:stream"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                checked_path(name)
