"""Count evidence about algorithms, not general page, syntax, or expiry checks."""
from html import escape

LABELS = ("QUANTUM-VULNERABLE", "PQC", "HYBRID", "SYMMETRIC/HASH", "UNKNOWN")
LIMIT = 5
SCOPE = ("Counts describe the selected evidence, not deployed systems. "
         "An HTTPS handshake alone does not show migration readiness.")


def summarize(inputs):
    counts = dict.fromkeys(LABELS, 0)
    ranked = []
    for source, display, findings, is_file in inputs:
        vulnerable = 0
        for f in findings:
            if not f["pqc_relevant"]:
                continue
            label = f["pqc_status"]
            counts[label] += 1
            vulnerable += label == "QUANTUM-VULNERABLE"
        if is_file and vulnerable:
            ranked.append({"source": source, "file": display, "vulnerable_findings": vulnerable})
    ranked.sort(key=lambda item: (-item["vulnerable_findings"], item["source"]))
    return {"counts": counts, "top_files": ranked[:LIMIT], "scope": SCOPE}


def summary_text(summary):
    return ["Post-quantum summary",
            " | ".join(f"{s}: {summary['counts'][s]}" for s in LABELS),
            "Files to review for migration first (by number of quantum-vulnerable findings):",
            *([f"  {x['file']}: {x['vulnerable_findings']}" for x in summary["top_files"]]
              or ["  None identified in the selected evidence."]),
            summary["scope"]]


def summary_html(summary):
    badges = "".join(f'<div><dt>{escape(label)}</dt><dd>{summary["counts"][label]}</dd></div>'
                     for label in LABELS)
    files = "".join(f"<li><strong>{escape(x['file'])}</strong> · {x['vulnerable_findings']} "
                    f"quantum-vulnerable finding{'s' if x['vulnerable_findings'] != 1 else ''}</li>"
                    for x in summary["top_files"])
    return ('<section id="pqc-summary" aria-labelledby="pqc-heading"><small>CIPHER ROSE / CRYPTO INVENTORY</small>'
            '<h2 id="pqc-heading">Post-quantum summary</h2><dl class="pqc-counts">'+badges+'</dl>'
            '<h3>Files to review for migration first</h3>'
            +("<ol>"+files+"</ol>" if files else "<p>None identified in the selected evidence.</p>")
            +'<p>Ranked by quantum-vulnerable findings, not by business impact.</p>'
            +f'<p>{escape(summary["scope"])}</p></section>')
