import argparse
from datetime import date
from pathlib import Path
import sys
from . import __version__
from .files import checked_path, read_input, catalog, report_basename, ROOT
from .importers import parse_document
from .assess import evaluate
from .reporting import outputs

def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["feedback"]:
        from .feedback import main as feedback
        return feedback(argv[1:])
    if argv[:1] in (["review"], ["queue"]):
        from .review_queue import main as review
        return review(argv[1:])
    parser = argparse.ArgumentParser(description="Cipher Rose: review a public page, selected source, or local cryptographic evidence.")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("feedback", help="Review an authorized website URL or local source files; see feedback --help")
    sub.add_parser("review", help="Run a saved, explicitly scoped local review queue; see review --help")
    for name in ("demo", "assess"):
        cmd = sub.add_parser(name)
        cmd.add_argument("--out", required=True, help="New private local folder; parent must already exist")
        cmd.add_argument("--as-of", help="ISO evaluation date; defaults to catalog verification date")
        if name == "assess":
            for kind in ("manifest","certificate","configuration","tls-config"):
                cmd.add_argument("--"+kind, action="append", default=[], metavar="FILE")
            cmd.add_argument("--catalog", choices=(1, 2), default=2, type=int,
                             help="Dated reference snapshot (default: 2; 1: legacy references)")
            cmd.add_argument("--include-filenames", action="store_true",
                             help="Put simple input basenames (never full paths) in this local report")
    args = parser.parse_args(argv)
    if args.command == "demo":
        folder = ROOT/"fixtures"/"synthetic"
        inputs = [("manifest",folder/"package.json"),("certificate",folder/"legacy.certmeta.json"),
                  ("certificate",folder/"mixed.certmeta.json"),("configuration",folder/"edge.cryptoconfig.json")]
    else:
        inputs = [(k,p) for k in ("manifest","certificate","configuration","tls-config")
                  for p in getattr(args,k.replace("-","_"))]
    if not 1 <= len(inputs) <= 32:
        print("Supply 1 to 32 explicitly authorized files.",file=sys.stderr)
        return 2
    # No input paths, user-controlled values, or OS exception text in diagnostics.
    try:
        dest = checked_path(args.out)
        if dest.exists() or not dest.parent.is_dir():
            raise ValueError
        kb, digest = catalog(getattr(args, "catalog", 2))
        ds = args.as_of if args.as_of is not None else kb["verified_on"]
        when = date.fromisoformat(ds)
        if when.isoformat() != ds or ds < kb["verified_on"]:
            raise ValueError
    except (ValueError,OSError,KeyError,TypeError):
        print("Check catalog, ISO date (not before snapshot), or new output directory.",file=sys.stderr)
        return 2
    src, seen = [], set()
    for n,(kind,p) in enumerate(inputs,1):
        try:
            raw, identity = read_input(kind,p)
            if identity in seen:
                raise ValueError
            seen.add(identity)
            src.append((kind,parse_document(kind,raw)))
            del raw
        except (ValueError,OSError):
            print(f"Input {n} ({kind}) rejected: use a unique, bounded, approved local metadata file.",file=sys.stderr)
            return 2
    labels = ([report_basename(p, f"input-{n:02d}") for n, (_, p) in enumerate(inputs, 1)]
              if args.command == "demo" or args.include_filenames else None)
    report = evaluate(src,kb,digest,when, display_names=labels)
    payloads = outputs(report)
    try:
        dest.mkdir(mode=0o700)
        for filename,content in payloads.items():
            with (dest/filename).open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(content)
        # Completeness signal: do not consume an output directory without this last file.
        with (dest/"COMPLETE").open("x", encoding="ascii", newline="\n") as stream:
            stream.write("cipher-rose.report/1\n")
    except OSError:
        print("Cannot create a complete new report. Preserve existing files; choose a new private directory.",file=sys.stderr)
        return 2
    print(f"Completed: {len(src)} inputs, {len(report['observations'])} observations. Open index.html or report.txt.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
