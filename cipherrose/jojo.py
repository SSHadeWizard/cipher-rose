"""Cipher Rose edition of Max Marin Works / TTIB CARE’s native Jojo perimeter.

Adapted from ttib-care-pilot/care_jojo.py (itself based on TTIB mobile JojoBorder).
Copyright (c) 2026 Maximillian Marin (Max Marin Works) and contributors.
SPDX-License-Identifier: MIT. See JOJO-MIT.txt for the complete permission notice.
"""
import ctypes
import math
import sys
import time
import tkinter as tk
from tkinter import ttk

_BG, _EDGE, _SKIN, _EYE, _TONGUE = '#071c20', '#295d50', '#91d7bd', '#071c20', '#e982a6'
_GUTTER, _INSET = 19, 8
_LAP, _TICK = 65.0, 40  # Seconds per circuit; Tk timer in milliseconds.


def prefers_reduced_motion():
    """Read, never change, the Windows client-area animation preference."""
    if sys.platform != 'win32':
        return True  # This Windows app cannot determine another desktop's setting.
    enabled = ctypes.c_int()
    try:
        ok = ctypes.windll.user32.SystemParametersInfoW(
            0x1042, 0, ctypes.byref(enabled), 0)  # SPI_GETCLIENTAREAANIMATION
    except (AttributeError, OSError):
        return True
    return not (ok and enabled.value)


class Track:
    """Clockwise rounded rectangle in pixels; returns position and tangent."""
    def __init__(self, width, height):
        self.w, self.h = max(2, width - 2*_INSET), max(2, height - 2*_INSET)
        self.r = min(12, self.w / 4, self.h / 4)
        self.x, self.y = self.w - 2*self.r, self.h - 2*self.r
        self.arc = math.pi*self.r/2
        self.length = 2*(self.x+self.y) + 4*self.arc

    def at(self, distance):
        d = distance % self.length
        r, x, y, a = self.r, self.x, self.y, self.arc
        i, j = _INSET, _INSET
        for straight, sx, sy, dx, dy, cx, cy, angle in (
            (x, i+r,j,        1,0,   i+r+x,j+r,   -math.pi/2),
            (y, i+self.w,j+r, 0,1,   i+r+x,j+r+y,  0),
            (x, i+r+x,j+self.h,-1,0, i+r,j+r+y,    math.pi/2),
            (y, i,j+r+y,      0,-1,  i+r,j+r,      math.pi),
        ):
            if d <= straight:
                return sx+dx*d, sy+dy*d, dx, dy
            d -= straight
            if d <= a:
                ang = angle + d/r
                u, v = math.cos(ang), math.sin(ang)
                return cx+r*u, cy+r*v, -v, u
            d -= a
        return i+r, j, 1, 0  # Floating-point wrap to origin.


class _Jojo:
    def __init__(self, shell, canvas, control):
        self.shell, self.canvas, self.control = shell, canvas, control
        self.phase, self.timer_id, self.paused = .052, None, False
        self.reduced = prefers_reduced_motion()
        self.alive, self.last, self.last_pref = True, None, 0.0
        self.track = Track(320, 200)
        self.line = canvas.create_line(0, 0, 0, 0, fill=_EDGE, width=1)
        self.segments = [
            canvas.create_oval(0,0,0,0, fill=_SKIN, outline='', tags='segment')
            for _ in range(24)
        ]
        self.tongue = [canvas.create_line(0,0,0,0, fill=_TONGUE, width=2)
                       for _ in range(3)]
        self.head = canvas.create_polygon(0,0,0,0,0,0, fill=_SKIN, outline='', tags='head')
        self.eyes = [canvas.create_oval(0,0,0,0, fill=_EYE, outline='') for _ in range(2)]
        control.configure(command=self.toggle)
        canvas.bind('<Configure>', self.resize)
        shell.bind('<Map>', self.sync)
        shell.bind('<Unmap>', self.stop)
        shell.bind('<Destroy>', self.destroy)
        # Windows broadcasts its preference change; Tk doesn't expose that event.
        # Recheck on focus return (also works while paused), plus once per second in motion.
        self.toplevel = shell.winfo_toplevel()
        self.focus_binding = self.toplevel.bind('<FocusIn>', self.sync, add='+')
        self.update_control()

    def resize(self, event):
        self.track = t = Track(event.width, event.height)
        points, current = [], 0
        for straight in (t.x,t.y,t.x,t.y):
            points += list(t.at(current)[:2])
            current += straight
            for step in range(5):
                points += list(t.at(current + step*t.arc/4)[:2])
            current += t.arc
        self.canvas.coords(self.line, *points)
        self.draw()

    def draw(self):
        t, c = self.track, self.canvas
        d = self.phase*t.length
        # The last-created segment lies near the head; cap length on small windows.
        spacing = min(7.2, t.length / 85)
        for index, item in enumerate(self.segments):
            x, y, _, _ = t.at(d - (len(self.segments)-index)*spacing)
            radius = min(4.3, 1.2 + index*.42)
            c.coords(item, x-radius, y-radius, x+radius, y+radius)
        x, y, dx, dy = t.at(d)
        def pos(along, across):
            return x + along*dx - across*dy, y + along*dy + across*dx
        tip, fork = pos(8,0), pos(13,0)
        for item, start, end in zip(self.tongue, (tip, fork, fork),
                                    (fork, pos(16,-2), pos(16,2))):
            c.coords(item, *start, *end)
        points = []
        for step in range(14):
            a = math.tau*step/14
            points.extend(pos(9*math.cos(a), 4.7*math.sin(a)))
        c.coords(self.head, *points)
        for eye, sign in zip(self.eyes, (-1, 1)):
            ex, ey = pos(4, sign*2.4)
            c.coords(eye, ex-1.2, ey-1.2, ex+1.2, ey+1.2)

    def update_control(self):
        self.control.configure(text=('Jojo paused · reduced motion' if self.reduced else
                                     'Resume Jojo' if self.paused else 'Pause Jojo'),
                               state='disabled' if self.reduced else 'normal')

    def visible(self):
        return self.shell.winfo_viewable() and self.toplevel.state() not in ('iconic', 'withdrawn')

    def stop(self, event=None):
        if self.timer_id is not None:
            self.shell.after_cancel(self.timer_id)
            self.timer_id = None
        self.last = None

    def sync(self, event=None):
        if not self.alive:
            return
        self.reduced = prefers_reduced_motion()
        self.last_pref = time.monotonic()
        self.update_control()
        if self.reduced or self.paused or not self.visible():
            self.stop()
        elif self.timer_id is None:
            self.last = time.monotonic()
            self.timer_id = self.shell.after(_TICK, self.tick)

    def toggle(self):
        if not self.reduced:
            self.paused = not self.paused
            self.sync()

    def tick(self):
        self.timer_id = None
        if not self.alive:
            return
        now = time.monotonic()
        if now-self.last_pref >= 1:
            self.reduced = prefers_reduced_motion()
            self.last_pref = now
            self.update_control()
        if self.reduced or self.paused or not self.visible():
            self.stop()
            return
        self.phase = (self.phase + min(.25, max(0, now - self.last))/_LAP) % 1
        self.last = now
        self.draw()
        self.timer_id = self.shell.after(_TICK, self.tick)

    def destroy(self, event=None):
        self.alive = False
        self.stop()
        self.toplevel.unbind('<FocusIn>', self.focus_binding)


def frame_with_jojo(root):
    """Return the normal content host; the decorative canvas is *under* it."""
    shell = tk.Frame(root, bg=_BG, borderwidth=0, highlightthickness=0, takefocus=0)
    shell.pack(fill='both', expand=True)
    canvas = tk.Canvas(shell, name='jojo_top', bg=_BG, borderwidth=0,
                       highlightthickness=0, takefocus=0)
    canvas.place(x=0, y=0, relwidth=1, relheight=1)
    control = ttk.Button(shell, name='jojo_motion', takefocus=1, padding=(8,1))
    control.pack(side='bottom', anchor='e', padx=_GUTTER, pady=(2,_GUTTER))
    host = ttk.Frame(shell, name='review_content', style='Rose.TFrame', takefocus=0)
    host.pack(fill='both', expand=True, padx=_GUTTER, pady=(_GUTTER,0))
    host.jojo = _Jojo(shell, canvas, control)
    return host
