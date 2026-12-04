"""Render one internal report contract. Interactive disclosure is native HTML, not JavaScript."""
from html import escape
import json
from .brand import REPORT_CSS
from .pqc_summary import summary_text, summary_html


def plain(r):
    score = r["readiness"]
    lines = ["PROJECT CIPHER ROSE | Max Marin Works R&D", "The cipher changes. The meaning remains.",
             *summary_text(r["post_quantum_summary"]), "",
             f"Evaluation: {r['evaluation_date']}    Catalog: {r['catalog']['version']}    Rules: {r['ruleset']}",
             f"Evidence checks: {score['evidence_checks_met']}/{score['evidence_checks_possible']}"
             f"    Deployment readiness: {score['deployment_status']}", score["interpretation"],
             f"Inputs with no recognized observations: {score['unmatched_inputs']} (not a clean bill of health).", ""]
    for src in r["sources"]:
        lines.append(f"{src['id']}: {src['type']}, {src['observations']} observation(s)")
    for row in r["observations"]:
        lines.extend(("", row["id"]+"  "+row["evidence"]["category"].upper()))
        lines.append(", ".join(f"{k}: {v if v is not None else 'unknown'}" for k,v in row["evidence"].items() if k != "category"))
        lines.append("Missing: "+", ".join(k for k,v in row["checks"].items() if not v))
        for f in row["findings"]:
            badge = " · " + f["pqc_status"] if f["pqc_relevant"] else ""
            lines.extend([f"  [{f['priority']}; {f['basis']}; {f['code']}{badge}] {f['explanation']}",
                          "  Next: "+f["next_action"]+"  Effort: "+f["complexity"]])
            if f["reference"]:
                lines.append("  Source: "+r["references"][f["reference"]])
    lines.extend(("", "No changes authorized or made to any examined system."))
    return "\n".join(lines)+"\n"


def html(r):
    e = lambda value: escape(str(value), quote=True)
    s = r["readiness"]
    items = []
    for row in r["observations"]:
        ev = row["evidence"]
        data = "; ".join(f"{e(k)}: {e(v if v is not None else 'unknown')}" for k,v in ev.items() if k != "category")
        fs = "".join("<li><strong>"+e(f["priority"])+": "+e(f["code"])+"</strong> ("+e(f["basis"])+")<br>"
                     +(e(f["pqc_status"])+" · " if f["pqc_relevant"] else "")+e(f["explanation"])+"<br>Next: "+e(f["next_action"])+"<br>Effort: "+e(f["complexity"])
                     +("<br>Source: "+e(r["references"][f["reference"]]) if f["reference"] else "")+"</li>" for f in row["findings"])
        missing = ", ".join(e(k) for k,v in row["checks"].items() if not v)
        items.append(f"<details open><summary>{e(row['id'])} · {e(ev['category'])}</summary><p>{data}</p><p>Missing: {missing}</p><ul>{fs}</ul></details>")
    queue = [(f["priority"],row["id"],f["next_action"]) for row in r["observations"] for f in row["findings"]]
    # Collapse identical follow-ups per observation, e.g. the same subject-key and issuer family.
    priorities = {"review first":0, "plan":1, "investigate":2, "verify":3}
    queue = list(dict.fromkeys(sorted(queue, key=lambda x:(priorities[x[0]],x[1],x[2]))))
    todo = "".join(f"<li><strong>{e(p)}</strong> ({e(i)}): {e(a)}</li>" for p,i,a in queue)
    unmatched = ", ".join(e(src["id"]) for src in r["sources"] if not src["observations"]) or "none"
    return f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Cipher Rose | Local readiness report</title><style>{REPORT_CSS}</style>
<main><header>MAX MARIN WORKS · LOCAL R&amp;D REPORT<h1>Project Cipher Rose</h1>The cipher changes. The meaning remains.</header>
{summary_html(r['post_quantum_summary'])}
<h2>What can we act on?</h2><p><b>{len(r['sources'])} inputs · {len(items)} observations · {s['evidence_checks_met']}/{s['evidence_checks_possible']} evidence checks met</b></p>
<p>Deployment readiness: <strong>not demonstrated.</strong> {e(s['interpretation'])}</p>
<p>Inputs with no known match: {unmatched}. An empty result does not establish that cryptography is absent.</p>
<h2>Review order</h2><ol>{todo or '<li>Collect a supported evidence export before making a recommendation.</li>'}</ol>
<h2>Evidence and gaps</h2>{''.join(items)}<footer><small>Evaluation {e(r['evaluation_date'])} · catalog {e(r['catalog']['version'])} checked {e(r['catalog']['verified_on'])} · rules {e(r['ruleset'])}</small></footer></main></html>"""


def outputs(r):
    return {"report.json":json.dumps(r, indent=2, ensure_ascii=False, allow_nan=False)+"\n",
            "report.txt":plain(r), "index.html":html(r)}
