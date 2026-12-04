"""Local path policy. Intended for stable directories controlled by the operator."""
import ctypes
import json
import hashlib
import os
import re
import stat
from pathlib import Path
from .importers import MAX_DOCUMENT_BYTES

ROOT = Path(__file__).resolve().parent.parent


def report_basename(value, fallback):
    """Opt-in local report labels: never paths, control characters or markup."""
    name = Path(value).name
    return name if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,95}", name) else fallback


def checked_path(value):
    s = os.fspath(value)
    if not s or s.startswith(("//", "\\\\")) or ".." in Path(s).parts:
        raise ValueError("Choose a plain local path without parent traversal.")
    if os.name == "nt" and Path(s).drive and not Path(s).is_absolute():
        raise ValueError("Drive-relative paths are not accepted.")
    p = Path(os.path.abspath(s))
    if os.name == "nt":
        if (":" in str(p)[2:] or not p.drive or len(p.drive) != 2
                or ctypes.windll.kernel32.GetDriveTypeW(str(p.anchor)) not in (2, 3, 6)
                or (os.path.isreserved(s) if hasattr(os.path, "isreserved") else
                    any(Path(c).is_reserved() for c in p.parts[1:]))):
            raise ValueError("A local regular path is required.")
    for component in (*reversed(p.parents), p):
        try:
            st = component.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & 0x400:
            raise ValueError("Linked paths are not accepted.")
    return p


def read_input(kind, value):
    p = checked_path(value)
    if not ((kind == "manifest" and p.name == "package.json")
            or (kind == "certificate" and p.name.endswith(".certmeta.json"))
            or (kind == "configuration" and p.name.endswith(".cryptoconfig.json"))
            or (kind == "tls-config" and p.suffix.lower() in (".cnf", ".conf"))):
        raise ValueError("Input name does not match its allowed format.")
    before = p.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_DOCUMENT_BYTES:
        raise ValueError("Input must be a bounded regular file.")
    flags = os.O_RDONLY | getattr(os,"O_BINARY",0) | getattr(os,"O_NOFOLLOW",0) | getattr(os,"O_NONBLOCK",0)
    with os.fdopen(os.open(p, flags), "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or not os.path.samestat(st, before):
            raise ValueError("Input changed before opening.")
        data = f.read(MAX_DOCUMENT_BYTES+1)
        after = os.fstat(f.fileno())
        if len(data) != st.st_size or len(data) > MAX_DOCUMENT_BYTES or st.st_mtime_ns != after.st_mtime_ns:
            raise ValueError("Input changed or exceeded its bound.")
    return data, (st.st_dev, st.st_ino)


def catalog(version=2):
    if type(version) is not int or version not in (1, 2):
        raise ValueError("Unsupported catalog edition.")
    p = ROOT / "knowledge" / f"standards-v{version}.json"
    raw = p.read_bytes()
    data = json.loads(raw)
    src = [x["id"] for x in data["sources"]]
    alg = [x["id"] for x in data["algorithms"]]
    if (data["schema"] != version or not src or len(set(src)) != len(src)
            or len(set(alg)) != len(alg) or "rfc10024" not in src
            or any(a["source"] not in src for a in data["algorithms"])):
        raise ValueError("Bundled catalog invalid.")
    if version == 2:
        from .pqc_summary import LABELS
        table = data.get("pqc_classification", {})
        if set(table) != set(LABELS) or not all(isinstance(ids, list) and ids for ids in table.values()):
            raise ValueError("Invalid PQC classification table.")
        ids = [key for group in table.values() for key in group]
        if not all(isinstance(i, str) for i in ids) or len(set(ids)) != len(ids) or "unknown" not in table["UNKNOWN"]:
            raise ValueError("Ambiguous PQC classification table.")
    return data, hashlib.sha256(raw).hexdigest()
