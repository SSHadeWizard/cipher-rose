"""Bounded static patterns for calls/declarations. Never import or run the selected code."""
import ast
import re

from .pqc import normalize


def _path(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _path(node.value)
        return base + "." + node.attr if base else ""
    return ""


def python_bindings(tree):
    """Use unambiguous module imports only; skip names assigned/shadowed anywhere."""
    names = {}
    for node in tree.body:
        if isinstance(node, ast.Import):
            for n in node.names:
                key = n.asname or n.name.partition(".")[0]
                names.setdefault(key, set()).add(n.name if n.asname else key)
        if isinstance(node, ast.ImportFrom) and not node.level and node.module:
            for n in node.names:
                names.setdefault(n.asname or n.name, set()).add(node.module + "." + n.name)
    shadow, top = set(), set(tree.body)
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            shadow.add(node.id)
        if isinstance(node, ast.arg):
            shadow.add(node.arg)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            shadow.add(node.name)
        if isinstance(node, (ast.Import, ast.ImportFrom)) and (node not in top or getattr(node, "level", 0)):
            shadow.update(n.asname or n.name.partition(".")[0] for n in node.names)
    return {k: next(iter(v)) for k, v in names.items() if len(v) == 1 and k not in shadow}


def python_call(node, bindings):
    """None = not covered; unknown = covered provider call with unresolved algorithm."""
    first, sep, rest = _path(node.func).partition(".")
    if first not in bindings:
        return None
    path = bindings[first] + sep + rest
    arg = node.args[0] if node.args else next((k.value for k in node.keywords
        if k.arg in ("alg_name", "name")), None)
    candidate = normalize(arg.value) if isinstance(arg, ast.Constant) else "unknown"
    if path in ("oqs.KeyEncapsulation", "oqs.Signature"):
        accepted = {"ml-kem"} if path.endswith("KeyEncapsulation") else {"ml-dsa", "slh-dsa"}
        return candidate if candidate in accepted else "unknown"
    if path.startswith("hashlib."):
        method = path.removeprefix("hashlib.")
        if method != "new" and not re.fullmatch(r"sha(?:224|256|384|512|3_(?:224|256|384|512))", method):
            return None
        result = candidate if method == "new" else normalize(method)
        return result if result.startswith("sha") else "unknown"
    root = "cryptography.hazmat.primitives."
    if not path.startswith(root):
        return None
    part = path.removeprefix(root)
    if re.fullmatch(r"hashes\.SHA(?:224|256|384|512|3_(?:224|256|384|512))", part):
        return normalize(part.split(".")[1])
    calls = {
        "asymmetric.rsa.generate_private_key": "rsa",
        "asymmetric.ec.ECDSA": "ecdsa", "asymmetric.ec.ECDH": "ecdh",
        "asymmetric.dh.generate_parameters": "dh", "asymmetric.dsa.generate_private_key": "dsa",
        "ciphers.algorithms.AES": "aes", "ciphers.algorithms.AES128": "aes-128",
        "ciphers.algorithms.AES256": "aes-256",
    }
    for curve in ("ed25519", "ed448", "x25519", "x448"):
        cls = ("Ed" if curve.startswith("ed") else "X") + curve.lstrip("edx")
        calls[f"asymmetric.{curve}.{cls}PrivateKey.generate"] = curve
    return calls.get(part)


_NOBLE_PREFIX = "@noble/post-quantum/"
_MODULES = {name: "#nodecrypto" for name in ("crypto", "node:crypto")}
for _family in ("ml-kem", "ml-dsa", "slh-dsa"):
    for _extension in ("", ".js"):
        _MODULES[_NOBLE_PREFIX + _family + _extension] = "#noble:" + _family


def literal_token(value):
    # Unknown strings, escapes, comments, credentials, etc. are never exposed.
    if value in _MODULES:
        return _MODULES[value]
    alg = normalize(value)
    return "#alg:" + alg if alg != "unknown" else "#literal"


_GEN = {"rsa", "dsa", "dh", "ed25519", "ed448", "x25519", "x448", "ml-kem", "ml-dsa", "slh-dsa"}
_NODE = {"generateKeyPairSync", "generateKeyPair", "createHash", "createCipheriv", "createDecipheriv"}


def javascript_calls(words):
    """Yield (token position, family). Honor the caller's lexical cutoffs and caps."""
    names, namespaces, nobles = {}, set(), {}
    for i, word in enumerate(words):
        if word == "import":
            # ESM namespace/default node:crypto import.
            if words[i+1:i+3] == ["*", "as"] and words[i+4:i+6] == ["from", "#nodecrypto"]:
                namespaces.add(words[i+3])
            if words[i+2:i+4] == ["from", "#nodecrypto"]:
                namespaces.add(words[i+1])
            # Only complete, short named imports with literal module names.
            if words[i+1:i+2] != ["{"]:
                continue
            try:
                end = words.index("}", i+2, i+75)
            except ValueError:
                continue
            if end+2 >= len(words) or words[end+1] != "from":
                continue
            module, p = words[end+2], i+2
            while p < end:
                name = words[p]
                alias = words[p+2] if words[p+1:p+2] == ["as"] and p+2 < end else name
                p += 3 if words[p+1:p+2] == ["as"] else 1
                if p < end and words[p] != ",":
                    break
                p += 1
                if module == "#nodecrypto" and name in _NODE:
                    names[alias] = name
                elif module.startswith("#noble:") and normalize(name) == module[7:]:
                    nobles[alias] = module[7:]
        if word in ("const", "let", "var") and words[i+2:i+7] == ["=", "require", "(", "#nodecrypto", ")"]:
            namespaces.add(words[i+1])
    # Avoid common local replacements, including function/arrow parameters. Lexical
    # patterns cannot resolve arbitrary scopes or type syntax; give up on that name
    # for the whole file if there is evidence it denotes a different object.
    tracked = namespaces | names.keys() | nobles.keys() | {"crypto"}
    shadow, stack = set(), []
    for i, word in enumerate(words):
        if word == "(":
            stack.append(i)
        elif word == ")" and stack:
            start = stack.pop()
            if (words[i+1:i+3] == ["=", ">"] or words[start-1:start] in (["function"], ["catch"])
                    or start > 1 and words[start-2] == "function"):
                shadow.update(tracked.intersection(words[start+1:i]) if i-start <= 128 else tracked)
        elif word in tracked:
            if words[i+1:i+3] == ["=", ">"] or (
                    words[i-1:i] in (["const"], ["let"], ["var"], ["class"], ["function"]) or
                    words[i+1:i+2] == ["="]) and words[i+1:i+6] != ["=", "require", "(", "#nodecrypto", ")"]:
                shadow.add(word)
    noble_ops = {"ml-kem": {"keygen", "encapsulate", "decapsulate"},
                 "ml-dsa": {"keygen", "sign", "verify"}, "slh-dsa": {"keygen", "sign", "verify"}}
    for i, word in enumerate(words):
        if word in shadow or (i and words[i-1] == "."):
            continue
        if (word in nobles and words[i+1:i+2] == ["."] and i+2 < len(words) and
                words[i+2] in noble_ops[nobles[word]] and words[i+3:i+4] == ["("]):
            yield i, nobles[word]
            continue
        if word in namespaces and words[i+1:i+2] == ["."] and words[i+2:i+3] and words[i+2] in _NODE:
            method, idx = words[i+2], i+3
        elif word in names and (not i or words[i-1] != "."):
            method, idx = names[word], i+1
        elif words[i:i+4] == ["crypto", ".", "subtle", "."] and i+4 < len(words):
            method, idx = words[i+4], i+5
            if method not in ("digest", "generateKey", "sign", "verify", "deriveBits", "deriveKey", "encrypt", "decrypt"):
                continue
        else:
            continue
        if words[idx:idx+1] != ["("]:
            continue
        idx += 1
        if words[idx:idx+3] == ["{", "name", ":"]:
            idx += 3
        # Dynamic/unrecognized literals do not imply a particular algorithm.
        if idx >= len(words) or not words[idx].startswith("#alg:") or words[idx+1:idx+2] not in ([","], [")"], ["}"]):
            if method in _NODE:
                yield i, "unknown"
            continue
        val = words[idx][5:]
        allowed = (val in _GEN if method.startswith("generateKeyPair") else
                   val.startswith("sha") if method in ("createHash", "digest") else
                   val.startswith("aes") if method in ("createCipheriv", "createDecipheriv") else
                   val in {"ecdsa", "eddsa", "ed25519", "ed448", "rsa", "ml-dsa", "slh-dsa"}
                   if method in ("sign", "verify") else
                   val in {"ecdh", "x25519", "x448"} if method in ("deriveBits", "deriveKey") else
                   val in {"rsa", "aes"} if method in ("encrypt", "decrypt") else
                   val in _GEN | {"ecdsa", "ecdh", "aes"})
        if allowed:
            yield i, val
