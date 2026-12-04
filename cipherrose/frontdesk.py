"""Attended desktop controls. Only the website review button initiates a network request."""
import os
import queue
import threading
import uuid
import webbrowser
from datetime import date, datetime
from pathlib import Path
from .files import checked_path
from .feedback import run_feedback
from .review_queue import run_queue
from .website import target


def new_output():
    base = (Path(os.environ["LOCALAPPDATA"]) if os.name == "nt" else Path.home() / ".local" / "state")
    folder = checked_path(base / "Max Marin Works" / "Cipher Rose" / "Reports")
    folder.mkdir(mode=0o700,parents=True,exist_ok=True)
    return folder / (datetime.now().strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:12])


def build(root, frame, label, dp):
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox
    label("What would you like to review?", "Section.Rose.TLabel")
    label("Paste a public page you’re allowed to review, or choose your code. Your feedback stays on this computer.", "Quiet.Rose.TLabel")
    url = ttk.Entry(frame)
    url.grid(sticky="ew",pady=(dp(3),dp(4)))
    label("Website address · example: https://example.org", "Quiet.Rose.TLabel")
    location = tk.StringVar(master=root, value="No review yet. Code is never uploaded or run. A website review requests only the one page.")
    buttons = ttk.Frame(frame, style="Rose.TFrame")
    buttons.grid(sticky="w",pady=(0,dp(4)))
    report = [None]
    mailbox = queue.Queue()
    busy = [False]
    def view():
        if report[0]:
            try:
                if not webbrowser.open(report[0].as_uri(),new=2):
                    raise OSError
            except (OSError,webbrowser.Error):
                location.set("Open your local report manually: " + str(report[0]))
    def start(operation):
        if busy[0]:
            return
        busy[0] = True
        report[0] = None
        for btn in controls:
            btn.configure(state="disabled")
        location.set("Reviewing…")
        def work():
            try:
                mailbox.put((True, operation()))
            except ValueError as e:
                mailbox.put((False, str(e)))
            except Exception:
                mailbox.put((False, "Review did not complete. Check local input, output permissions and connectivity for websites."))
        def poll():
            try:
                ok, value = mailbox.get_nowait()
            except queue.Empty:
                root.after(60,poll)
                return
            busy[0] = False
            for btn in controls[:-1]:
                btn.configure(state="normal")
            if ok:
                path, summary = value
                report[0] = path
                location.set(summary + "\nSaved on this PC: " + str(path.parent))
                open_btn.configure(state="normal")
            else:
                location.set("Not completed: " + value)
        threading.Thread(target=work,daemon=True).start()
        root.after(60,poll)
    def quick(**kw):
        path, data = run_feedback(new_output(),**kw)
        first = next((f for e in data["inputs"] for f in e["findings"] if f["level"] == "review"),None)
        summary = f"{data['counts']['review']} to review across {len(data['inputs'])} input(s). "
        summary += ("Start with: " + first["title"] + ". " + first["detail"]) if first else "No action flagged by these limited rules. Open feedback for observations and unknowns."
        if kw.get("code"):
            summary += "\n" + "  ·  ".join(f"File {i}: {Path(p).name}" for i,p in enumerate(kw["code"],1))
        return path, summary
    def site():
        value = url.get()
        try:
            target(value)
        except ValueError:
            location.set("Enter a public HTTPS address, without credentials, query parameters or a port. A simple #section is OK.")
            return
        start(lambda: quick(url=value))
    def select():
        files = filedialog.askopenfilenames(parent=root,title="Select code you are authorized to review",
                filetypes=[("Python, JavaScript and TypeScript",("*.py","*.js","*.mjs","*.cjs","*.ts","*.mts","*.cts","*.jsx","*.tsx"))])
        if files:
            start(lambda: quick(code=files))
    def saved():
        q = filedialog.askopenfilename(parent=root,title="Select a saved metadata review queue",filetypes=[("Queue JSON","*.json")])
        if not q:
            return
        baseline = None
        if messagebox.askyesno("Compare to a previous run?", "Choose Yes to select an earlier completed queue report. Choose No for a new baseline.", parent=root):
            baseline = filedialog.askdirectory(parent=root,title="Choose the previous completed queue report folder")
            if not baseline:
                return
        start(lambda: (run_queue(Path(q), new_output(),baseline=Path(baseline) if baseline else None,as_of=date.today().isoformat()), "Saved queue completed. Open feedback for results by project."))
    site_btn = ttk.Button(buttons,text="Review website",style="Primary.TButton",command=site)
    source_btn = ttk.Button(buttons,text="Choose code files…",command=select)
    site_btn.pack(side="left")
    source_btn.pack(side="left",padx=dp(4))
    url.bind("<Return>",lambda _: site())
    open_btn = ttk.Button(frame,text="Open feedback report",command=view,state="disabled")
    open_btn.grid(sticky="w")
    label("").configure(textvariable=location)
    queue_btn = ttk.Button(frame,text="Run a saved evidence queue…",command=saved)
    queue_btn.grid(sticky="w",pady=(0,dp(8)))
    controls = (site_btn,source_btn,queue_btn,open_btn)
    return {"url":url, "website":site_btn,"code":source_btn,"queue":queue_btn,"feedback":open_btn,"feedback_status":location}
