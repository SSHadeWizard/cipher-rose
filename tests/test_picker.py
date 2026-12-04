"""The window stays withdrawn; all dialogs and browser opens are replaced with test doubles."""
import json
import tempfile
import unittest
from datetime import date
from pathlib import Path
from unittest.mock import patch

from cipherrose import picker


class EvaluationDay(date):
    @classmethod
    def today(cls):
        return cls(2026,12,3)


class PickerContracts(unittest.TestCase):
    def test_closed_input_types(self):
        self.assertEqual(picker.classify_input("package.json"), "manifest")
        self.assertEqual(picker.classify_input("sample.certmeta.json"), "certificate")
        self.assertEqual(picker.classify_input("sample.cryptoconfig.json"), "configuration")
        for name in ("index.html", "backup.pem", "archive.ipa", "archive.aab", "pnpm-lock.yaml", "certmeta.json"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                picker.classify_input(name)

    def test_argument_builder_no_writes_and_nothing_from_filename_is_an_instruction(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(picker, "date", EvaluationDay):
            parent = Path(folder)
            f = parent/"synthetic; ordinary.certmeta.json"
            argv, dest = picker.assessment_args([f], parent, token="a"*32)
            self.assertFalse(dest.exists())
            self.assertFalse(f.exists())
            self.assertEqual(argv, ["assess","--out",str(dest),"--as-of","2026-12-03","--certificate",str(f)])
            self.assertEqual(dest.parent,parent)
            for paths in ([],[f,f],[f]*33):
                with self.subTest(paths=len(paths)), self.assertRaises(ValueError):
                    picker.assessment_args(paths,parent)
            with self.assertRaises(ValueError):
                picker.assessment_args([f],parent,token="../somewhere")

    def test_incomplete_or_wrong_schema_report_not_opened(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            for name in ("report.txt","report.json","index.html"):
                (p/name).write_text("", encoding="utf-8")
            with self.assertRaises((OSError,ValueError)):
                picker.completed_report(p)
            (p/"COMPLETE").write_bytes(b"other/2\n")
            with self.assertRaises(ValueError):
                picker.completed_report(p)


class HiddenPicker(unittest.TestCase):
    def setUp(self):
        try:
            import tkinter as tk
        except ImportError:
            self.skipTest("Tk unavailable")
        # Tcl-only initialization cannot display a window. Immediately withdraw after
        # loading Tk and before the first event-loop update or widget construction.
        self.root = tk.Tk(useTk=False)
        try:
            self.root.loadtk()
        except tk.TclError:
            self.skipTest("no GUI/display server available")
        self.root.withdraw()
        self.addCleanup(self.root.destroy)
        self.ui = picker.build_ui(self.root)
        self.root.update_idletasks()
        self.assertFalse(self.root.winfo_ismapped())

    def test_native_tk_uses_night_palette_without_optional_artwork(self):
        from tkinter import ttk
        from cipherrose import brand
        style = ttk.Style(self.root)
        self.assertEqual(self.root.cget("background"), brand.BG)
        self.assertIsNone(self.ui["brand_mark"])
        self.assertEqual(style.lookup(self.ui["website"].cget("style"),"foreground"), brand.INK)
        self.assertEqual(style.lookup(self.ui["website"].cget("style"),"background"), brand.MINT)
        self.assertEqual(self.ui["files"].cget("selectbackground"), brand.MINT)

    def test_local_mark_scales_down_without_clipping_header_copy(self):
        ui = self._with_synthetic_art()
        self.root.update_idletasks()
        mark = ui["brand_mark"]
        self.assertIsNotNone(mark)
        header = mark.master
        copy = [w for w in header.winfo_children() if w is not mark]
        self.assertIn("Project Cipher Rose", [w.cget("text") for w in copy])
        for logical_width, expected_size in ((800, 64), (340, 32), (800, 64)):
            width = round(logical_width*self.root.winfo_fpixels("1i")/96)
            header.event_generate("<Configure>", width=width, height=100)
            image = str(mark.cget("image"))
            self.assertEqual(self.root.tk.call("image", "type", image), "photo")
            self.assertEqual(self.root.tk.call("image", "width", image), expected_size)
            for widget in copy:
                available = widget.winfo_pixels(widget.cget("wraplength"))
                self.assertGreater(available, 0)
                self.assertLess(available + expected_size, width)
        self.assertFalse(self.root.winfo_ismapped())

    def test_missing_mark_and_unsupported_window_icon_leave_review_available(self):
        import tkinter as tk
        with tempfile.TemporaryDirectory() as empty, patch.object(picker, "ROOT", Path(empty)), \
                patch.object(self.root, "iconphoto") as icon:
            controls = picker.build_ui(self.root)
            self.assertIsNone(controls["brand_mark"])
            self.assertEqual(controls["code"].cget("text"), "Choose code files…")
            icon.assert_not_called()
        with patch.object(self.root, "iconphoto", side_effect=tk.TclError("unsupported")) as icon:
            controls = self._with_synthetic_art()
            self.assertIsNotNone(controls["brand_mark"])
            icon.assert_called_once()

    def _with_synthetic_art(self, **options):
        # No production artwork is part of this source edition. Generate blank
        # test-only PNGs in a private temporary folder to exercise sizing.
        import tkinter as tk
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            assets = base / "assets" / "brand"
            assets.mkdir(parents=True)
            for filename, size in (("cipher-rose-mark-64.png", 64), ("cipher-rose-master.png", 1254)):
                tk.PhotoImage(master=self.root, width=size, height=size).write(str(assets / filename), format="png")
            with patch.object(picker, "ROOT", base):
                return picker.build_ui(self.root, **options)

    def test_showcase_uses_large_master_and_resizes_to_keep_controls_readable(self):
        ui = self._with_synthetic_art(showcase=True)
        self.assertIn("Presentation", self.root.title())
        self.assertIsNotNone(ui["jojo"])
        self.assertEqual(ui["code"].cget("text"), "Choose code files…")
        mark = ui["brand_mark"]
        self.root.update_idletasks()
        scale = self.root.winfo_fpixels("1i") / 96
        for width, expected in ((round(314 + 650 * scale), 314), (round(340 * scale), 32),
                                (round(314 + 650 * scale), 314)):
            mark.master.event_generate("<Configure>", width=width, height=340)
            self.assertEqual(self.root.tk.call("image", "width", str(mark.cget("image"))), expected)
        self.assertFalse(self.root.winfo_ismapped())

    def test_hidden_buttons_generate_real_report_only_on_request(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(picker, "date", EvaluationDay), \
            patch("tkinter.filedialog.askopenfilenames") as select, \
            patch("tkinter.filedialog.askdirectory", return_value=directory) as choose_output, \
            patch("tkinter.messagebox.showwarning") as warning, patch("webbrowser.open", return_value=True) as show:
            folder = Path(directory)
            fixture = picker.ROOT/"fixtures"/"synthetic"
            select.return_value = (str(fixture/"mixed.certmeta.json"),str(fixture/"package.json"))
            u = self.ui
            self.assertTrue(u["run"].instate(["disabled"]))
            self.assertTrue(u["open"].instate(["disabled"]))
            u["sample"].invoke()
            self.assertEqual(show.call_args.args[0], (picker.ROOT/"example-report"/"index.html").as_uri())
            show.reset_mock()
            u["add"].invoke()
            self.assertTrue(u["run"].instate(["!disabled"]))
            self.assertIn("input-01   |   manifest", u["files"].get(0))
            self.assertIn("input-02   |   certificate", u["files"].get(1))
            self.assertEqual(list(folder.iterdir()),[])
            u["run"].invoke()
            choose_output.assert_called_once()
            show.assert_not_called()
            [result] = folder.iterdir()
            self.assertEqual(len(json.loads((result/"report.json").read_text(encoding="utf-8"))["observations"]),3)
            self.assertIn("3 observation",u["status"].get())
            self.assertTrue(u["open"].instate(["!disabled"]))
            u["open"].invoke()
            self.assertEqual(show.call_args.args[0], (result/"index.html").as_uri())
            u["files"].selection_set(0,"end")
            u["remove"].invoke()
            self.assertEqual(u["files"].size(), 0)
            self.assertTrue(u["run"].instate(["disabled"]))
            self.assertTrue(u["open"].instate(["disabled"]))
            warning.assert_not_called()
            self.assertFalse(self.root.winfo_ismapped())

    def test_hidden_unmatched_input_is_not_a_security_pass(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(picker, "date", EvaluationDay), \
            patch("tkinter.filedialog.askopenfilenames") as select, \
            patch("tkinter.filedialog.askdirectory", return_value=directory), \
            patch("tkinter.messagebox.showwarning") as warning, patch("webbrowser.open") as show:
            p = Path(directory)/"package.json"
            p.write_text('{"dependencies":{"unrecognized-synthetic-package":"1.0.0"}}',encoding="utf-8")
            select.return_value = (str(p),)
            self.ui["add"].invoke()
            self.ui["run"].invoke()
            self.assertIn("No recognized matches", self.ui["status"].get())
            self.assertIn("does not mean secure", self.ui["status"].get())
            warning.assert_not_called()
            show.assert_not_called()
            self.assertFalse(self.root.winfo_ismapped())


if __name__ == "__main__":
    unittest.main()
