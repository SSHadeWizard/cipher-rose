"""A manually run, local release-evidence comparison; no network, scheduler or code execution."""
import argparse
from collections import Counter
from datetime import date
import hashlib
import html
import json
import os
from pathlib import Path
import re
import stat
import sys

from . import __version__
from .brand import REPORT_CSS
from .assess import RULESET, evaluate
from .files import ROOT, catalog, checked_path, read_input
from .importers import _PACKAGES, parse_document
from .reporting import outputs

_FIELDS = {"manifest": ("version",), "certificate": ("algorithm", "signature_algorithm",
           "signature_hash", "subject_parameter", "issuer_parameter", "not_after", "key_bits"),
           "configuration": ("protocol", "vendor", "authentication", "groups", "algorithms")}
_LIB = {f"{scope}:{pkg}" for scope in ("direct", "development", "optional") for pkg in _PACKAGES}
_STATE = "cipher-rose.queue-state/1"
_MARK = b"cipher-rose.queue/1\n"
_HEX = re.compile(r"[a-f0-9]{64}\Z")


def _require(condition):
    if not condition:
        raise ValueError("Invalid queue, scope, evidence or baseline; no comparison authorized.")


def _bytes(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _hash(data):
    return hashlib.sha256(data).hexdigest()


def _obj(raw):
    def unique(pairs):
        d = {}
        for key, val in pairs:
            _require(key not in d)
            d[key] = val
        return d
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=lambda _: _require(False))


def _exact(obj, keys):
    return isinstance(obj, dict) and set(obj) == set(keys)


def _local_bytes(path, maximum):
    path = checked_path(path)
    before = path.lstat()
    _require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= maximum)
    flags = os.O_RDONLY | getattr(os,"O_BINARY",0) | getattr(os,"O_NOFOLLOW",0) | getattr(os,"O_NONBLOCK",0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        st = os.fstat(stream.fileno())
        _require(stat.S_ISREG(st.st_mode) and os.path.samestat(st,before))
        raw = stream.read(maximum+1)
        _require(len(raw) == st.st_size and len(raw) <= maximum and os.fstat(stream.fileno()).st_mtime_ns == st.st_mtime_ns)
    return raw


def _ids(value, prefix, limit):
    _require(isinstance(value, list) and 1 <= len(value) <= limit)
    _require(all(isinstance(x,dict) and isinstance(x.get("id"),str) for x in value))
    ordered = sorted(value, key=lambda x:x["id"])
    _require([x["id"] for x in ordered] == [f"{prefix}-{n:02d}" for n in range(1,len(ordered)+1)])
    return ordered


def _load_queue(qpath):
    _require(qpath.name == "review-queue.json")
    spec = _obj(_local_bytes(qpath, 32768))
    _require(_exact(spec, ("schema","projects")) and type(spec["schema"]) is int and spec["schema"] == 1)
    result, count = {}, 0
    for project in _ids(spec["projects"], "project", 8):
        _require(_exact(project, ("id","inputs")))
        sources = []
        for src in _ids(project["inputs"], "input", 32):
            _require(_exact(src, ("id","kind","path")) and isinstance(src["kind"], str) and src["kind"] in _FIELDS)
            rel = src["path"]
            _require(isinstance(rel,str) and len(rel)<=300)
            # Slash-only portable relative names; never accept a URL/device path, '..', a glob or a hidden path.
            parts=rel.split("/")
            _require(1<=len(parts)<=10 and all(re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_. -]{0,79}", p)
                                              and not p.endswith((".", " ")) for p in parts))
            path=checked_path(qpath.parent.joinpath(*parts))
            _require(path.is_relative_to(qpath.parent))
            sources.append((src["id"],src["kind"],path))
            count+=1
        result[project["id"]] = sources
    _require(count<=32)
    # Hash only for local scope binding. Not a signature, public identity or anonymization promise.
    scope = _hash(_bytes([os.path.normcase(str(qpath.parent)), [
        [p, [[s,k,os.path.normcase(str(f.relative_to(qpath.parent)))] for s,k,f in srcs]]
        for p,srcs in result.items()]]))
    return result, scope


def _state_for(report):
    state = {s["id"]:{"kind":s["type"],"items":{}} for s in report["sources"]}
    for row in report["observations"]:
        ev = row["evidence"]
        label = (ev["scope"]+":"+ev["library"]) if ev["category"]=="library" else ev["category"]
        area = state[row["source"]]
        area["items"][label] = {
            "fields": {k: (_hash(_bytes(ev[k])) if ev.get(k) not in (None,"unknown") else None)
                       for k in _FIELDS[area["kind"]]},
            "review": _hash(_bytes(sorted((f["code"],f["basis"],f["priority"]) for f in row["findings"])))}
    return state


def _baseline(folder, new):
    marker = _local_bytes(folder/"QUEUE-COMPLETE",100)
    raw = _local_bytes(folder/"queue-state.json", 4*1024*1024)
    _require(marker == _MARK + _hash(raw).encode("ascii")+b"\n")
    old=_obj(raw)
    _require(_exact(old,new) and all(old[k]==new[k] for k in ("schema","scope","engine","ruleset","catalog")))
    _require(isinstance(old["as_of"], str) and date.fromisoformat(old["as_of"]).isoformat()==old["as_of"]
             and old["as_of"]<=new["as_of"])
    _require(_exact(old["projects"],new["projects"]))
    for p,pr in new["projects"].items():
        sources=old["projects"][p]
        _require(_exact(sources,pr))
        for s,src in pr.items():
            prev=sources[s]
            _require(_exact(prev,("kind","items")) and prev["kind"]==src["kind"] and isinstance(prev["items"],dict))
            kind=src["kind"]
            allowed=_LIB if kind=="manifest" else {kind}
            _require(set(prev["items"]).issubset(allowed))
            _require(kind=="manifest" or len(prev["items"])==1)
            for item in prev["items"].values():
                _require(_exact(item,("fields","review")) and _exact(item["fields"],_FIELDS[kind]))
                _require(isinstance(item["review"],str) and _HEX.fullmatch(item["review"]))
                _require(all(v is None or isinstance(v,str) and _HEX.fullmatch(v) for v in item["fields"].values()))
    return old


def _changes(old, new):
    changes=[]
    def add(event,field=None):
        changes.append(dict(project=p,source=s,item=item,event=event,field=field))
    for p,pr in new["projects"].items():
        for s,source in pr.items():
            before = old["projects"][p][s]["items"]
            after = source["items"]
            for item in sorted(before.keys()|after.keys()):
                if item not in before:
                    add("declaration added");continue
                if item not in after:
                    add("declaration no longer in export");continue
                for field,v in after[item]["fields"].items():
                    prior=before[item]["fields"][field]
                    if v!=prior:
                        add("detail now unknown" if v is None else
                            "detail now known" if prior is None else "declared value changed",field)
                if after[item]["review"]!=before[item]["review"]:
                    add("review finding changed")
    return changes


def _write(directory,name,data):
    if not isinstance(data,bytes):
        data=data.encode("utf-8")
    with (directory/name).open("xb") as stream:
        stream.write(data)


def run_queue(queue, out, *, baseline=None, as_of=None):
    """Return the *new* queue overview path. No input code runs; no work is scheduled."""
    qpath,dest=checked_path(queue),checked_path(out)
    projects,scope=_load_queue(qpath)
    _require(not dest.exists() and dest.parent.is_dir() and not dest.is_relative_to(qpath.parent))
    kb,digest=catalog()
    ds = as_of if as_of is not None else kb["verified_on"]
    _require(type(ds) is str and date.fromisoformat(ds).isoformat()==ds and ds>=kb["verified_on"])
    state={"schema":_STATE,"engine":__version__,"ruleset":RULESET,"catalog":digest,"scope":scope,
           "as_of":ds,"projects":{}}
    reports,seen={},set()
    for pid,sources in projects.items():
        normal=[]
        for sid,kind,path in sources:
            raw,identity=read_input(kind,path)
            _require(identity not in seen)
            seen.add(identity)
            normal.append((kind,parse_document(kind,raw)))
            del raw
        report=evaluate(normal,kb,digest,date.fromisoformat(ds))
        reports[pid]=report
        state["projects"][pid]=_state_for(report)
    old=None
    if baseline is not None:
        prev=checked_path(baseline)
        _require(prev.is_dir() and not dest.is_relative_to(prev))
        old=_baseline(prev,state)
    changes=_changes(old,state) if old else []
    summary={"schema":"cipher-rose.queue-review/1","as_of":ds,"baseline_date":old["as_of"] if old else None,
             "status":"baseline created" if not old else "changes need review" if changes else "no comparable changes",
             "changes":changes,"counts":dict(sorted(Counter(c["event"] for c in changes).items())),
             "projects":{p:{"inputs":len(r["sources"]),"observations":len(r["observations"]),
                             "unmatched_inputs":r["readiness"]["unmatched_inputs"]} for p,r in reports.items()}}
    dest.mkdir(mode=0o700)
    for p,report in reports.items():
        folder=dest/p
        folder.mkdir(mode=0o700)
        for name,text in outputs(report).items():
            _write(folder,name,text)
        _write(folder,"COMPLETE","cipher-rose.report/1\n")
    _write(dest,"review.json",json.dumps(summary,indent=2)+"\n")
    sections="".join(f'<li><a href="{p}/index.html">{p}</a>: {t["observations"]} observations in {t["inputs"]} inputs; {t["unmatched_inputs"]} inputs with no known match.</li>' for p,t in summary["projects"].items())
    lines="".join("<li>"+html.escape(" / ".join([c["project"],c["source"],c["item"],c["event"]]+([c["field"]] if c["field"] else [])))+"</li>" for c in changes)
    _write(dest,"index.html",f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><title>Cipher Rose | Review queue</title>
<style>{REPORT_CSS}</style>
<main><header>MAX MARIN WORKS · LOCAL REVIEW QUEUE<h1>{summary['status'].capitalize()}</h1></header>
<p>Evaluation {ds}. Baseline: {summary['baseline_date'] or 'first run'}. Review the evidence with its owner. Unchanged or absent declarations do not prove security or deployed behavior.</p>
<h2>Project reports</h2><ul>{sections}</ul><h2>Changes requiring a person</h2><ul>{lines or '<li>No differences reported. On the first run, inspect each project report to establish a baseline.</li>'}</ul>
<p>Confirm findings, propose the smallest change to its owner, test it separately, then provide fresh prepared evidence for comparison. No project code was run, repaired or published.</p><a href="review.json">Review JSON</a></main></html>""")
    raw=_bytes(state)+b"\n"
    _write(dest,"queue-state.json",raw)
    _write(dest,"QUEUE-COMPLETE",_MARK+_hash(raw).encode("ascii")+b"\n")
    return dest/"index.html"


def main(argv=None):
    parser=argparse.ArgumentParser(prog="cipherrose review",description="Review a saved queue of explicitly authorized local evidence.")
    parser.add_argument("--queue",default=str(ROOT/"fixtures"/"review-queue.json"))
    parser.add_argument("--out",required=True,help="New private local folder outside the evidence staging tree")
    parser.add_argument("--baseline",help="Completed prior queue result from the same scope and policy")
    parser.add_argument("--as-of",help="ISO evaluation date, default: bundled snapshot date")
    args=parser.parse_args(argv)
    try:
        run_queue(args.queue,args.out,baseline=args.baseline,as_of=args.as_of)
    except (ValueError,TypeError,KeyError,RecursionError,OSError):
        print("Queue blocked: check the private queue, approved local inputs, fresh output folder, date or matching complete baseline. Do not use incomplete output.",file=sys.stderr)
        return 2
    print("Review queue complete. Open index.html in the new report folder.")
    return 0


if __name__=="__main__":
    raise SystemExit(main())
