"""An optional local, operator-driven file picker for the existing CLI."""
import json
import os
import stat
import subprocess
import sys
import uuid
import webbrowser
from datetime import date, datetime
from pathlib import Path
from .files import ROOT, checked_path


def classify_input(path):
    name = Path(path).name
    if name == "package.json":
        return "manifest"
    if name.endswith(".certmeta.json"):
        return "certificate"
    if name.endswith(".cryptoconfig.json"):
        return "configuration"
    if Path(name).suffix.lower() in (".cnf", ".conf"):
        return "tls-config"
    raise ValueError("Choose package.json, *.certmeta.json, *.cryptoconfig.json or a prepared TLS .cnf/.conf.")


def assessment_args(paths, output_parent, *, token=None):
    """Build arguments for the actual CLI without reading files or creating outputs."""
    if not 1 <= len(paths) <= 32:
        raise ValueError("Choose 1 to 32 prepared local files.")
    parent = checked_path(output_parent)
    if not parent.is_dir():
        raise ValueError("Choose an existing private local output folder.")
    salt = uuid.uuid4().hex if token is None else token
    if not isinstance(salt, str) or len(salt) != 32 or any(c not in "0123456789abcdef" for c in salt):
        raise ValueError("Invalid report identifier.")
    dest = parent / ("cipher-rose-" + datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + salt[:12])
    if dest.exists():
        raise ValueError("That report folder already exists. Select Run again for a new folder.")
    argv = ["assess", "--out", str(dest), "--as-of", date.today().isoformat()]
    selected = set()
    for path in paths:
        p = checked_path(path)
        if p in selected:
            raise ValueError("Each input must be a different file.")
        selected.add(p)
        argv.extend(("--" + classify_input(p), str(p)))
    return argv, dest


def completed_report(folder):
    """Only open a known, complete result from this run or the bundled example."""
    directory = checked_path(folder)
    if not directory.is_dir():
        raise ValueError("No complete local report.")
    for name in ("COMPLETE", "report.json", "report.txt", "index.html"):
        p = checked_path(directory / name)
        if not stat.S_ISREG(p.lstat().st_mode):
            raise ValueError("No complete local report.")
    with (directory / "COMPLETE").open("rb") as stream:
        if stream.read(32) != b"cipher-rose.report/1\n":
            raise ValueError("Unrecognized or incomplete report.")
    return directory / "index.html"


def run_assessment(paths, parent):
    argv, dest = assessment_args(paths, parent)
    try:
        prefix = [sys.executable] if getattr(sys, "frozen", False) else [sys.executable, "-B", "-m", "cipherrose"]
        process = subprocess.run([*prefix, *argv],
                                 cwd=ROOT, capture_output=True, timeout=90, check=False,
                                 creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0)
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError("The local reader could not finish. Do not use an incomplete report.") from None
    if process.returncode:
        # Do not relay command lines, filenames or unreviewed OS error text from the subprocess.
        raise ValueError("Reader rejected this run. Check input names, file sizes, schemas, local paths, system date and output permissions.")
    completed_report(dest)
    return dest


def _build_header(root, surface, family, pts, dp, width, forest, mint, paper, *, showcase=False):
    """Use the app-owned mark when available; the title stands on its own without it."""
    import tkinter as tk

    inset, gap, compact = dp(20), dp(12), dp(500)
    header = tk.Frame(surface, background=forest, padx=inset, pady=dp(12))
    header.pack(fill="x")
    header.columnconfigure(1, weight=1)
    mark = None
    presentation = None
    try:
        full = tk.PhotoImage(master=header, file=str(ROOT/"assets"/"brand"/"cipher-rose-mark-64.png"))
    except (OSError, tk.TclError):
        pass  # Missing or unreadable artwork must not prevent a local review.
    else:
        small = full.subsample(2)
        if showcase:
            try:
                master = tk.PhotoImage(master=header, file=str(ROOT/"assets"/"brand"/"cipher-rose-master.png"))
                presentation = master.subsample(4)  # 314px directly from the 1254px original.
            except (OSError, tk.TclError):
                pass  # Minimal installs can still show the standard mark.
        mark = tk.Label(header, bg=paper, borderwidth=0, highlightthickness=0, padx=0, pady=0)
        mark.grid(row=0, column=0, rowspan=3, sticky="w", padx=(0, gap))
        try:
            root.iconphoto(True, full)
        except tk.TclError:
            pass  # Some window managers do not implement application icons.

    titles = []
    for row, (text, size, weight, color) in enumerate((
            ("MAX MARIN WORKS   /   RESEARCH & DEVELOPMENT", pts, "bold", mint),
            ("Project Cipher Rose", pts+12, "bold", "#ffffff"),
            ("The cipher changes. The meaning remains.", pts, "normal", "#e6f5ee"))):
        label = tk.Label(header, text=text, fg=color, bg=forest, font=(family, size, weight),
                         anchor="w", justify="left")
        label.grid(row=row, column=1, sticky="ew")
        titles.append(label)

    def fit(available):
        text_width = available - 2*inset - 4  # label borders and padding
        if mark is not None:
            image = small if available < compact else full
            if presentation is not None and available >= presentation.width() + dp(300):
                image = presentation
            mark.configure(image=image)
            text_width -= image.width() + gap
        for label in titles:
            label.configure(wraplength=max(1, text_width))

    fit(width)
    # The binding retains the displayed Tk images for this header's lifetime.
    header.bind("<Configure>", lambda ev: fit(ev.width))
    return mark


def build_ui(root, *, showcase=False):
    """Build widgets without mapping the root or opening user files, browsers or dialogs."""
    import tkinter as tk
    from tkinter import filedialog, font, messagebox, ttk

    root.title("Project Cipher Rose · " + ("Presentation" if showcase else "Local evidence review"))
    default = font.nametofont("TkDefaultFont", root=root).actual()
    family = default["family"]
    pts = max(10, abs(default["size"]))
    # Frame and type use the display's Tk scaling, not a hard-coded desktop DPI.
    dp = lambda n: max(1, round(n * root.winfo_fpixels("1i") / 96))
    screen_w, screen_h = root.winfo_screenwidth(), root.winfo_screenheight()
    width = min(dp(800), max(250, screen_w - dp(36)))
    height = min(dp(700), max(220, screen_h - dp(90)))
    root.geometry(f"{width}x{height}")
    root.minsize(min(width, dp(400)), min(height, dp(340)))
    from . import brand
    from .jojo import frame_with_jojo
    style = ttk.Style(root)
    brand.configure_desktop(root, style, family, pts, dp)

    # The entire workspace scrolls on small displays; grants no special global keyboard hooks.
    content = frame_with_jojo(root)
    scroll_frame = ttk.Frame(content, style="Rose.TFrame")
    scroll_frame.pack(fill="both", expand=True)
    scroll_frame.rowconfigure(0, weight=1)
    scroll_frame.columnconfigure(0, weight=1)
    canvas = tk.Canvas(scroll_frame, background=brand.BG, highlightthickness=0, takefocus=0)
    scrollbar = ttk.Scrollbar(scroll_frame, orient="vertical", command=canvas.yview)
    canvas.configure(yscrollcommand=scrollbar.set)
    canvas.grid(row=0, column=0, sticky="nsew")
    scrollbar.grid(row=0, column=1, sticky="ns")
    surface = ttk.Frame(canvas, style="Rose.TFrame")
    pane = canvas.create_window(0,0,window=surface,anchor="nw")
    canvas.bind("<Configure>", lambda ev: canvas.itemconfigure(pane, width=max(1,ev.width)))
    surface.bind("<Configure>", lambda _: canvas.configure(scrollregion=canvas.bbox("all")))
    brand_mark = _build_header(root, surface, family, pts, dp, width, brand.PANEL, brand.MINT, brand.MARK_BACKING, showcase=showcase)
    page = ttk.Frame(surface, style="Rose.TFrame", padding=(dp(20),dp(12)))
    page.pack(fill="x")
    page.columnconfigure(0, weight=1)
    wrapped = []
    def label(text, style_name="Rose.TLabel", pad=2):
        w = ttk.Label(page,text=text,style=style_name,justify="left",wraplength=max(150,width-dp(76)))
        w.grid(sticky="ew",pady=(0,dp(pad)))
        wrapped.append(w)
        return w
    from .frontdesk import build as build_frontdesk
    front = build_frontdesk(root, page, label, dp)
    ttk.Separator(page).grid(sticky="ew",pady=(0,dp(8)))
    label("Advanced: cryptographic evidence", "Section.Rose.TLabel")
    label("Choose files you are allowed to review. Cipher Rose reads their declarations and shows what needs verification. Nothing is uploaded, installed or changed in your files.", "Quiet.Rose.TLabel", 6)
    demo_btn = ttk.Button(page, text="View sample report", style="Action.TButton",
                          command=lambda: show(ROOT/"example-report"))
    demo_btn.grid(sticky="w",pady=(0,dp(10)))
    ttk.Separator(page).grid(sticky="ew",pady=(0,dp(8)))
    label("1. Choose evidence files", "Section.Rose.TLabel")
    label("Use a package.json, certificate or crypto JSON export, or prepared TLS .cnf/.conf. For websites or code, use the controls above.", "Quiet.Rose.TLabel", 4)
    box = ttk.Frame(page,style="Rose.TFrame")
    box.grid(sticky="ew")
    box.columnconfigure(0,weight=1)
    files = tk.Listbox(box, height=4, selectmode="extended", exportselection=False,
                       font=(family, pts), foreground=brand.TEXT, background=brand.FIELD,
                       selectforeground=brand.INK, selectbackground=brand.MINT, highlightcolor=brand.MINT,
                       highlightbackground=brand.EDGE,
                       highlightthickness=1)
    files.grid(row=0,column=0,sticky="ew")
    list_y = ttk.Scrollbar(box, orient="vertical", command=files.yview)
    list_x = ttk.Scrollbar(box, orient="horizontal", command=files.xview)
    files.configure(yscrollcommand=list_y.set,xscrollcommand=list_x.set)
    list_y.grid(row=0,column=1,sticky="ns")
    list_x.grid(row=1,column=0,sticky="ew")
    inputs = []
    last = None
    status = tk.StringVar(master=root, value="No files selected. Start with Add files, or view the synthetic sample report above.")

    def refresh():
        files.delete(0, "end")
        for i,p in enumerate(inputs, 1):
            files.insert("end", f"input-{i:02d}   |   {classify_input(p)}   |   {p}")
        run_btn.configure(state="normal" if inputs else "disabled")
        remove_btn.configure(state="normal" if inputs else "disabled")

    def add():
        nonlocal last
        picks = filedialog.askopenfilenames(parent=root, title="Choose prepared local inputs",
                     filetypes=[("Supported evidence", ("package.json", "*.certmeta.json", "*.cryptoconfig.json", "*.cnf", "*.conf"))])
        if not picks:
            return
        try:
            additions = []
            for path in picks:
                classify_input(path)
                p = checked_path(path)
                if p not in inputs and p not in additions:
                    additions.append(p)
            if len(inputs)+len(additions) > 32:
                raise ValueError("Choose up to 32 files.")
        except (OSError,ValueError):
            messagebox.showwarning("Unsupported selection", "Select at most 32 supported files on a trusted local disk.", parent=root)
            return
        inputs.extend(additions)
        # Match the CLI's grouping so the on-screen file map corresponds to the report.
        inputs.sort(key=lambda p: ("manifest", "certificate", "configuration", "tls-config").index(classify_input(p)))
        last = None
        view_btn.configure(state="disabled")
        refresh()
        status.set(f"{len(inputs)} selected. Choose Run assessment, then pick a private local folder for your report.")

    def remove():
        nonlocal last
        for i in reversed(files.curselection()):
            del inputs[i]
        last = None
        view_btn.configure(state="disabled")
        refresh()
        status.set(f"{len(inputs)} file(s) selected.")

    def show(folder):
        try:
            dashboard = completed_report(folder)
            if not webbrowser.open(dashboard.as_uri(), new=2):
                raise OSError
        except (ValueError,OSError,webbrowser.Error):
            messagebox.showwarning("Report not opened", "Open index.html manually in a completed report folder.", parent=root)

    def run():
        nonlocal last
        if not inputs:
            return
        parent = filedialog.askdirectory(parent=root, title="Choose a private LOCAL folder for your new report", mustexist=True)
        if not parent:
            return
        run_btn.configure(state="disabled")
        last = None
        view_btn.configure(state="disabled")
        status.set("Reading selected inputs locally…")
        root.update_idletasks()
        try:
            last = run_assessment(inputs, parent)
            summary = json.loads((last / "report.json").read_text(encoding="utf-8"))
            count = len(summary["observations"])
            note = "No recognized matches. That does not mean secure." if count == 0 else f"{count} observation(s). Runtime use and compliance are not proven."
            status.set(f"{note}\nChoose Open report to see findings. Saved in: {last}")
            view_btn.configure(state="normal")
        except (ValueError,OSError,KeyError,TypeError):
            status.set("Run did not finish. Check supported file names and schemas, local file permissions and the date. Do not use an incomplete report.")
        finally:
            refresh()

    actions = ttk.Frame(page,style="Rose.TFrame")
    actions.grid(sticky="w", pady=(dp(4),dp(10)))
    add_btn = ttk.Button(actions, text="Add files…", style="Action.TButton", command=add)
    add_btn.pack(side="left")
    remove_btn = ttk.Button(actions, text="Remove selected", style="Action.TButton", command=remove, state="disabled")
    remove_btn.pack(side="left", padx=dp(6))
    label("2. Run and review", "Section.Rose.TLabel")
    label("Choose where to save your report. Each run creates its own folder and leaves earlier reports alone.", "Quiet.Rose.TLabel", 4)
    output_actions = ttk.Frame(page,style="Rose.TFrame")
    output_actions.grid(sticky="w")
    run_btn = ttk.Button(output_actions, text="Run assessment…", style="Action.TButton", command=run, state="disabled")
    run_btn.pack(side="left")
    view_btn = ttk.Button(output_actions, text="Open report", style="Action.TButton", command=lambda: show(last) if last else None, state="disabled")
    view_btn.pack(side="left", padx=dp(6))
    sw = label("", pad=4)
    sw.configure(textvariable=status)
    sw.grid_configure(pady=(dp(8),dp(4)))
    def wrap_to_width(ev):
        wrap = max(dp(160), ev.width-dp(40))
        for w in wrapped:
            if w.winfo_pixels(w.cget("wraplength")) != wrap:
                w.configure(wraplength=wrap)
    page.bind("<Configure>", wrap_to_width)
    # As keyboard focus advances, make the focused control visible on a short screen.
    def follow_focus(ev):
        w = ev.widget
        if not w.winfo_ismapped() or not surface.winfo_ismapped():
            return
        top = w.winfo_rooty()-surface.winfo_rooty()
        bottom = top+w.winfo_height()
        visible = canvas.canvasy(0)
        height = max(1,surface.winfo_height())
        view_height = canvas.winfo_height()
        if top < visible:
            canvas.yview_moveto(max(0,(top-dp(4))/height))
        elif bottom > visible+view_height:
            canvas.yview_moveto(max(0,(bottom+dp(4)-view_height)/height))
    for w in (front["url"],front["website"],front["code"],front["feedback"],front["queue"],demo_btn,files,add_btn,remove_btn,run_btn,view_btn):
        w.bind("<FocusIn>",follow_focus,add="+")
    return {**front, "jojo":content.jojo, "brand_mark":brand_mark, "sample":demo_btn, "add":add_btn, "remove":remove_btn, "files":files,
            "run":run_btn, "open":view_btn, "status":status}


def main(*, showcase=False):
    try:
        import tkinter as tk
    except ImportError:
        print("This Python has no Tk file picker. Use the CLI instructions in README.md.", file=sys.stderr)
        return 2
    try:
        root = tk.Tk()
    except tk.TclError:
        print("No graphical desktop is available. Use the CLI instructions in README.md.", file=sys.stderr)
        return 2
    build_ui(root, showcase=showcase)
    root.mainloop()
    return 0


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Open the local Cipher Rose desktop.")
    parser.add_argument("--showcase", action="store_true", help="Show a large rose mark on wide windows.")
    raise SystemExit(main(showcase=parser.parse_args().showcase))
