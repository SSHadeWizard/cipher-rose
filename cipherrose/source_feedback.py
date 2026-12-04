"""Read one authorized, prepared source file. Never import it or execute any of it."""
import ast
import io
import os
from pathlib import Path
import re
import stat
import tokenize
import warnings

from .files import checked_path
from .source_crypto import javascript_calls, literal_token, python_bindings, python_call


_KINDS = {".py": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
          ".jsx": "jsx", ".ts": "typescript", ".mts": "typescript", ".cts": "typescript", ".tsx": "tsx"}
_DISPLAY = {"python": "Python", "javascript": "JavaScript", "typescript": "TypeScript",
            "jsx": "JSX", "tsx": "TSX"}
_MAX_BYTES = 128 * 1024
_MAX_FINDINGS = 24
_REFUSAL = "Source not reviewed. Select a small, private, regular UTF-8 source file without credentials or links."
_SENSITIVE_NAME = re.compile(
    r"(?i)(?:^|[._-])(?:secret[s]?|credentials?|keystore|password[s]?|tokens?|private[-_]?key)(?:$|[._-])")
# A rejection filter, not a complete secret detector. Never return any input-derived string.
_SECRET = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]*PRIVATE KEY|OPENSSH PRIVATE KEY)-----"
    r"|\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|AKIA[A-Z0-9]{16})"
    r"|\bBearer[ \t]+[A-Za-z0-9._~-]{12,}"
    r"|[?&](?:sig|signature|access_token|X-Amz-Signature)=[A-Za-z0-9%_./+=-]{8,}"
    r"|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    r"|(?<![A-Za-z0-9])(?:[A-Za-z0-9]{1,32}_){0,3}(?:password|passwd|passphrase|(?:api|private)[-_]?key|"
    r"(?:client[-_]?)?secret|(?:access[-_]?|refresh[-_]?|auth[-_]?)?token|authorization)"
    r"""['"]?\s*\]?\s*[:=]\s*[rubf]{0,2}(['"`])[^\r\n'"`]+\1""", re.I)


def _reject():
    raise ValueError(_REFUSAL)


def _read(path):
    p = checked_path(path)
    kind = _KINDS.get(p.suffix.lower())
    if not kind or p.name.startswith(".") or _SENSITIVE_NAME.search(p.name):
        _reject()
    before = p.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or not 0 < before.st_size <= _MAX_BYTES:
        _reject()
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(p, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not os.path.samestat(before, opened) or not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1:
            _reject()
        raw = stream.read(_MAX_BYTES + 1)
        final = os.fstat(stream.fileno())
        if (len(raw) != opened.st_size or len(raw) > _MAX_BYTES or final.st_nlink != 1
                or final.st_mtime_ns != opened.st_mtime_ns or final.st_size != opened.st_size):
            _reject()
    source = raw.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
    if not source.strip() or any(ord(c) < 32 and c not in "\n\t" or ord(c) == 127 for c in source):
        _reject()
    lines = source.splitlines()
    if len(lines) > 3000 or any(len(x) > 2000 for x in lines) or _SECRET.search(source):
        _reject()
    return kind, source


class _Report:
    def __init__(self, kind):
        self.data = {"label": "Selected " + _DISPLAY[kind] + " source", "kind": kind,
                     "findings": [], "limitations": [
                         "Only the selected text was read. No imports, dependencies, network, runtime behavior or deployed builds were inspected.",
                         "A line marker calls for human review; it is not proof of a defect, security or compliance."
                     ]}
        self.truncated = False

    def add(self, level, title, detail, line=None, algorithm=None):
        findings = self.data["findings"]
        if len(findings) >= _MAX_FINDINGS:
            if not self.truncated:
                self.data["limitations"].append("Only the first 24 observations are shown; this review is partial.")
                self.truncated = True
            return
        item = {"level": level, "title": title, "detail": detail}
        if line is not None:
            item["line"] = line
        if algorithm is not None:
            item["algorithm"] = algorithm
        findings.append(item)

    def crypto(self, algorithm, line):
        self.add("info", "Cryptographic algorithm call pattern",
                 "A supported static call pattern names this algorithm, or leaves its name unresolved. "
                 "Confirm the deployed provider, configuration and actual use.", line, algorithm)


def _syntax_review(report, line):
    report.add("review", "Python syntax could not be parsed",
               "Check this location and the statement immediately before it using the project's target Python version. No AST rules ran.",
               line if type(line) is int and line > 0 else None)


def _python(text, report):
    # AST compilation can exhaust the interpreter's C stack on adversarial expressions.
    # Bound logical statement length and nesting before handing anything to its parser.
    logical = nesting = total = 0
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            total += 1
            logical += 1
            if tok.type == tokenize.NEWLINE:
                logical = 0
            if tok.type == tokenize.OP:
                if tok.string in ("(", "[", "{"):
                    nesting += 1
                if tok.string in (")", "]", "}"):
                    nesting = max(0, nesting - 1)
            if logical > 260 or nesting > 48 or total > 18000:
                _reject()
    except tokenize.TokenError as exc:
        loc = exc.args[1] if len(exc.args) > 1 else None
        _syntax_review(report, loc[0] if isinstance(loc, tuple) and loc else None)
        return
    except (SyntaxError, IndentationError) as exc:
        _syntax_review(report, exc.lineno)
        return
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(text, filename="<selected source>")
    except SyntaxError as exc:
        _syntax_review(report, exc.lineno)
        return
    report.add("info", "Python syntax parsed", "Parsed with this tool's Python grammar. No code was executed or type-checked.")
    providers = {"hashlib", "ssl", "hmac", "secrets", "cryptography", "nacl", "oqs"}
    bindings = python_bindings(tree)
    nodes = sorted(ast.walk(tree), key=lambda node: getattr(node, "lineno", 0))
    for node in nodes:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [name.name for name in node.names] if isinstance(node, ast.Import) else [node.module or ""]
            if any(n.split(".")[0] in providers for n in names) and not getattr(node, "level", 0):
                report.add("info", "Cryptography-related import declared",
                           "Record the provider and its deployed version separately; this import does not establish actual algorithms or runtime use.", node.lineno, "unknown")
        if isinstance(node, ast.Call):
            algorithm = python_call(node, bindings)
            if algorithm is not None:
                report.crypto(algorithm, node.lineno)
        if isinstance(node, ast.ExceptHandler) and (
                node.type is None or isinstance(node.type, ast.Name) and node.type.id in {"Exception", "BaseException"}):
            report.add("review", "Broad exception handler",
                       "Check which failures are expected. Narrow the handler or document what it reports and how the caller recovers.", node.lineno)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for default in [*node.args.defaults, *node.args.kw_defaults]:
                if isinstance(default, (ast.Dict, ast.List, ast.Set, ast.DictComp, ast.ListComp, ast.SetComp)):
                    report.add("review", "Mutable argument default",
                               "This value is constructed once. If callers need independent state, construct it inside the function and test two consecutive calls.",
                               default.lineno)
    if len(report.data["findings"]) == 1:
        report.add("info", "No selected Python patterns observed", "These narrow checks cover broad handlers, mutable defaults and selected provider imports. They are not a general code audit.")


_TYPE_TOKEN = re.compile(r"""\s*([A-Za-z_$][A-Za-z0-9_$]*|'[^'\\\r\n]*'|"[^"\\\r\n]*"|[<>{}\[\].,:;|?()])""", re.ASCII)


def _typed_hook_end(text, start):
    """Recognize a small type grammar, only at an assignment to a typed hook call.

    No recovery, backtracking across alternatives, or code rules inside a type.
    A bounded lookahead and depth limit keep malformed inputs cheap.
    """
    cap = min(len(text), start + 512)
    pos = start

    def peek():
        match = _TYPE_TOKEN.match(text, pos, cap)
        return match[1] if match else ""

    def take(expected):
        nonlocal pos
        match = _TYPE_TOKEN.match(text, pos, cap)
        if match and match[1] == expected:
            pos = match.end()
            return True
        return False

    def name():
        word = peek()
        return bool(word and (word[0].isalpha() or word[0] in "_$") and take(word))

    def type_expr(depth):
        if depth > 8:
            return False
        while True:
            if take("{"):
                while not take("}"):
                    if not name():
                        return False
                    take("?")
                    if not take(":") or not type_expr(depth + 1):
                        return False
                    if not (take(";") or take(",") or peek() == "}"):
                        return False
            elif peek().startswith(("'", '"')):
                take(peek())
            else:
                take("typeof")
                if not name():
                    return False
                while take("."):
                    if not name():
                        return False
                if take("<"):
                    if not type_expr(depth + 1):
                        return False
                    while take(","):
                        if not type_expr(depth + 1):
                            return False
                    if not take(">"):
                        return False
            while take("["):
                if not take("]"):
                    return False
            if not take("|"):
                return True

    return pos if take("<") and type_expr(0) and take(">") and peek() == "(" else None


def _js_tokens(text, kind):
    # Token-pattern feedback only. Hide strings and comments; do not pretend this is a JS/TS parser.
    # At grammar ambiguities stop rather than matching literal content as executable source.
    pos = 0
    line = 1
    tokens = []
    while pos < len(text):
        start = pos
        where = line
        ch = text[pos]
        val = None
        if ch.isspace():
            pos += 1
        elif text.startswith("//", pos):
            end = text.find("\n", pos + 2)
            pos = len(text) if end == -1 else end
        elif text.startswith("/*", pos):
            end = text.find("*/", pos + 2)
            if end == -1:
                return tokens, where
            pos = end + 2
        elif ch in ("'", '"'):
            pos += 1
            while pos < len(text) and text[pos] != ch:
                if text[pos] == "\\":
                    pos = min(pos + 2, len(text))
                elif text[pos] == "\n":
                    return tokens, where
                else:
                    pos += 1
            if pos >= len(text):
                return tokens, where
            pos += 1
            val = literal_token(text[start+1:pos-1])
        elif ch == "<" and kind in {"tsx", "typescript"} and tokens and tokens[-1][0] in {"useRef", "useState"}:
            prefix = [word for word, _ in tokens[-4:-1]]
            if prefix[-1:] != ["="] and prefix != ["=", "React", "."]:
                return tokens, where
            end = _typed_hook_end(text, pos)
            if end is None:
                return tokens, where
            val = "#type"
            pos = end
        elif ch in ("`", "/", "<"):
            return tokens, where  # template interpolation, regexp/division and JSX/text need full grammar
        elif ch.isascii() and (ch.isalpha() or ch in "_$"):
            pos += 1
            while pos < len(text) and text[pos].isascii() and (text[pos].isalnum() or text[pos] in "_$"):
                pos += 1
            val = text[start:pos]
        else:
            val = ch
            pos += 1
        line += text.count("\n", start, pos)
        if val is not None:
            tokens.append((val, where))
            if len(tokens) > 18000:
                _reject()
    return tokens, None


def _javascript(text, report):
    tokens, stop = _js_tokens(text, report.data["kind"])
    report.data["limitations"].append(
        "JavaScript and TypeScript feedback uses lexical patterns, not a parser, bundler or type checker. A name can refer to a different object.")
    words = [w for w, _ in tokens]
    crypto = dict(javascript_calls(words))
    for i, (w, line) in enumerate(tokens):
        if i in crypto:
            report.crypto(crypto[i], line)
        if words[i:i+4] == ["console", ".", "log", "("]:
            report.add("review", "Console logging call pattern",
                       "Check that this diagnostic belongs in release builds and that it never writes customer content or credentials.", line)
        if words[i:i+3] == ["crypto", ".", "subtle"] and i not in crypto:
            report.add("info", "Web Crypto interface reference",
                       "Check what provider and algorithms the target browser or mobile runtime actually supports. A reference does not prove runtime use.", line, "unknown")
        if w == "catch" and (words[i+1:i+3] == ["{", "}"] or
                (words[i+1:i+2] == ["("] and words[i+3:i+6] == [")", "{", "}"])):
            report.add("review", "Empty catch block pattern",
                       "A comment-only handler also matches. Check whether ignoring the error is intentional and whether the stated recovery or retry path is tested.", line)
    if stop is not None:
        total = text.count("\n") + int(not text.endswith("\n"))
        report.data["limitations"].append(
            f"Stopped at line {stop} of {total}; that line and the remainder were not fully evaluated.")
        report.add("info", "Partial token review",
                   "Analysis stopped at an ambiguous or incomplete construct (for example JSX, a template, or a slash). Remaining lines were not evaluated. Use the project's own parser to check them.", stop)
    if not report.data["findings"]:
        report.add("info", "No selected JavaScript-family patterns observed",
                   "The selected patterns concern console logging, empty catches and Web Crypto references. This result does not validate syntax or application behavior.")


def analyze_source(path: Path) -> dict:
    """Return fixed-vocabulary observations or raise a sanitized ValueError. Never return raw evidence."""
    try:
        kind, text = _read(path)
        report = _Report(kind)
        (_python if kind == "python" else _javascript)(text, report)
        return report.data
    except (ValueError, TypeError, OSError, RecursionError, OverflowError, MemoryError):
        raise ValueError(_REFUSAL) from None
