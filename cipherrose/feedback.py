"""Front-door review: a public URL or selected local source. Never execute input."""
import argparse
from datetime import datetime, timezone
from html import escape
import json
from pathlib import Path
import sys
from . import __version__
from .brand import REPORT_CSS
from .files import checked_path
from .website import analyze_website


def run_feedback(out, *, url=None, code=()):
    from .source_feedback import analyze_source
    dest = checked_path(out)
    if dest.exists() or not dest.parent.is_dir():
        raise ValueError("Choose a new report folder in an existing local directory.")
    if bool(url) == bool(code) or len(code) > 12:
        raise ValueError("Enter one public URL or select 1–12 local source files.")
    if url:
        entries = [analyze_website(url)]
    else:
        files = [checked_path(p) for p in code]
        if len(set(files)) != len(files):
            raise ValueError("Select each source file only once.")
        entries = []
        for i, path in enumerate(files, 1):
            try:
                entry = analyze_source(path)
            except (OSError, ValueError):
                raise ValueError(f"File {i} could not be reviewed. Choose a supported, bounded, regular local source file without credential material.") from None
            entry["label"] = f"File {i} ({entry['kind']})"
            entries.append(entry)
    counts = {key: sum(f["level"] == key for e in entries for f in e["findings"]) for key in ("review","info","good")}
    report = {"schema":"cipher-rose.feedback/1", "tool_version":__version__,
              "at_utc":datetime.now(timezone.utc).isoformat(timespec="seconds"),
              "counts": counts, "inputs": entries}
    summary = f"{counts['review']} to review · {counts['good']} positive observations · {counts['info']} notes"
    lines = ["Cipher Rose | Review feedback", summary, ""]
    page = ['<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">',
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">',
            '<title>Review feedback · Cipher Rose</title><style>'+REPORT_CSS+'</style><main><small>MAX MARIN WORKS / PROJECT CIPHER ROSE</small><h1>Review feedback</h1><p>',
            escape(summary), '</p><p>Review items first. A positive observation is not a security certification.</p>']
    for e in entries:
        lines.append(e["label"])
        page.append("<h2>" + escape(e["label"]) + "</h2>")
        for f in sorted(e["findings"], key=lambda f: ("review","info","good").index(f["level"])):
            loc = f" · line {f['line']}" if f.get("line") else ""
            title = f["level"].upper() + loc + " — " + f["title"]
            lines += [title, f["detail"]]
            page.append(f'<article class="{f["level"]}"><b>{escape(title)}</b><p>{escape(f["detail"])}</p></article>')
        lines.append("Not established:")
        page.append("<h3>Limits of this check</h3><ul>")
        for limit in e["limitations"]:
            page.append("<li>" + escape(limit) + "</li>")
            lines.append("• " + limit)
        page.append("</ul>")
        lines.append("")
    page.append("</main></html>")
    dest.mkdir(mode=0o700)
    for name, data in (("index.html","".join(page)), ("feedback.json",json.dumps(report,indent=2)), ("feedback.txt","\n".join(lines)),
                       ("FEEDBACK-COMPLETE","cipher-rose.feedback/1\n")):
        with (dest / name).open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(data)
    return dest / "index.html", report


def main(argv=None):
    p = argparse.ArgumentParser(description="Read ONE authorized public HTTPS page or explicitly selected source files. No crawling, execution or fixes.")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--url",help="Public address without a login or query; optionally check a #section")
    g.add_argument("--code",action="append",default=[],help="Local Python, JavaScript, TypeScript, JSX or TSX source; repeat to add files")
    p.add_argument("--out",required=True,help="New report folder in an existing local parent")
    a = p.parse_args(argv)
    try:
        _, report = run_feedback(a.out, url=a.url, code=a.code)
    except ValueError as e:
        print(f"Review not completed: {e}",file=sys.stderr)
        return 2
    except OSError:
        print("Review not completed: check local file access and output permissions.",file=sys.stderr)
        return 2
    print(f"Reviewed {len(report['inputs'])} input(s); {report['counts']['review']} item(s) to review. Open index.html.")
    return 0
