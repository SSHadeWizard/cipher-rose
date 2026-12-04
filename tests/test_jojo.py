"""Real native picker with fake motion preferences; no review, network or visible window."""
import sys
import time
import unittest
from unittest.mock import patch

try:
    import tkinter as tk
    from cipherrose import jojo, picker
except ImportError:
    tk = None


@unittest.skipIf(tk is None, "Tk not installed")
class PickerJojoTests(unittest.TestCase):
    def setUp(self):
        self.root = tk.Tk(useTk=False)
        try:
            self.root.loadtk()
        except tk.TclError:
            self.skipTest("No graphical desktop")
        self.root.withdraw()
        self.addCleanup(self.root.destroy)
        # The test window is fully transparent and cannot take keyboard focus
        # on Windows, including when we exercise real map/minimize transitions.
        self.root.attributes('-alpha',0)
        if sys.platform == 'win32':
            self.root.attributes('-disabled',True)
        pref = patch('cipherrose.jojo.prefers_reduced_motion',return_value=False)
        self.pref = pref.start()
        self.addCleanup(pref.stop)
        self.ui = picker.build_ui(self.root)
        self.j = self.ui['jojo']

    def layout(self, w=780, h=620):
        self.root.geometry(f'{w}x{h}+0+0')
        self.root.deiconify()
        self.root.update()

    def wait_for(self, fn):
        until = time.monotonic()+2
        while time.monotonic()<until:
            self.root.update()
            if fn():
                return
            time.sleep(.01)
        self.fail('Expected Tk state not observed')

    def test_picker_animates_pauses_and_all_controls_fit_at_minimum_width(self):
        self.layout()
        phase, items = self.j.phase, self.j.canvas.find_all()
        self.wait_for(lambda: self.j.phase != phase)
        self.assertEqual(self.j.control.cget('text'),'Pause Jojo')
        self.assertEqual(str(self.j.control.cget('takefocus')),'1')
        self.assertEqual(str(self.j.canvas.cget('takefocus')),'0')
        self.j.control.invoke()
        phase = self.j.phase
        self.assertIsNone(self.j.timer_id)
        self.layout(*self.root.minsize())
        self.assertEqual(self.j.phase,phase)
        left = self.j.canvas.winfo_rootx()+jojo._GUTTER
        right = self.j.canvas.winfo_rootx()+self.j.canvas.winfo_width()-jojo._GUTTER
        for item in ('url','website','code','queue','feedback','files','run','open','add','remove'):
            w = self.ui[item]
            with self.subTest(item=item):
                self.assertGreaterEqual(w.winfo_rootx(),left)
                self.assertLessEqual(w.winfo_rootx()+w.winfo_width(),right)
                if item not in ('url','files'):
                    self.assertGreaterEqual(w.winfo_width(),w.winfo_reqwidth())
        self.assertEqual(self.j.control.cget('text'),'Resume Jojo')
        self.j.control.invoke()
        self.wait_for(lambda: self.j.phase!=phase)
        self.assertEqual(items,self.j.canvas.find_all())

    def test_four_sides_and_stable_round_corners(self):
        self.layout()
        self.j.control.invoke()
        t=self.j.track
        for d, direction in ((1,(1,0)),(t.x+t.arc+1,(0,1)),(t.x+t.y+2*t.arc+1,(-1,0)),
                             (2*t.x+t.y+3*t.arc+1,(0,-1))):
            self.j.phase=d/t.length
            self.j.draw()
            self.assertEqual(t.at(d)[2:],direction)
            x1,y1,x2,y2=self.j.canvas.bbox('head')
            self.assertTrue(x2<=jojo._GUTTER or y2<=jojo._GUTTER or
                            x1>=self.j.canvas.winfo_width()-jojo._GUTTER or
                            y1>=self.j.canvas.winfo_height()-jojo._GUTTER)
        self.assertEqual(len(self.j.canvas.find_withtag('head')),1)

    def test_reduced_motion_is_static_even_after_resize(self):
        self.pref.return_value=True
        self.layout()
        self.assertTrue(self.j.reduced)
        self.assertTrue(self.j.control.instate(['disabled']))
        phase=self.j.phase
        self.layout(620,430)
        self.assertEqual(self.j.phase,phase)
        self.assertIsNone(self.j.timer_id)
        self.assertTrue(self.j.canvas.find_withtag('head'))

    def test_minimize_restore_and_destroy_cleanup(self):
        self.layout()
        self.wait_for(lambda: self.j.timer_id is not None)
        self.root.iconify()
        self.wait_for(lambda: self.root.state()=='iconic' and self.j.timer_id is None)
        self.root.deiconify()
        self.wait_for(lambda: self.j.timer_id is not None)
        timer=self.j.timer_id
        self.j.shell.destroy()
        self.assertFalse(self.j.alive)
        self.assertIsNone(self.j.timer_id)
        self.assertNotIn(timer,self.root.tk.call('after','info'))
