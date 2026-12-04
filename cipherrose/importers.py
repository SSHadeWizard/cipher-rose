"""Passive projections of bounded JSON exports. No filesystem, network or subprocess I/O."""

import json
import math
import re
from datetime import date
from .pqc import normalize, normalize_group


MAX_DOCUMENT_BYTES = 256 * 1024
MAX_NODES = 8_192
MAX_DEPTH = 16
MAX_DEPENDENCIES = 1_024

# A package's presence is evidence of a declaration, not an installed version,
# loaded provider, enabled algorithm, or assurance about how it is used.
_PACKAGES = frozenset({
    "@noble/ciphers", "@noble/curves", "@noble/ed25519", "@noble/hashes",
    "@noble/post-quantum", "@peculiar/webcrypto", "bcrypt", "bcryptjs", "crypto-js",
    "elliptic", "expo-crypto", "expo-secure-store", "jose", "libsodium-wrappers", "libsodium-wrappers-sumo",
    "node-forge", "openpgp", "tweetnacl",
})
_SCOPES = {"dependencies": "direct", "optionalDependencies": "optional", "devDependencies": "development"}
_VERSION = re.compile(r"(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})", re.ASCII)
_SENSITIVE_FIELDS = frozenset({
    "password", "passwd", "passphrase", "privatekey", "secret", "clientsecret",
    "token", "accesstoken", "refreshtoken", "authorization", "cookie",
    "setcookie", "apikey", "authenticationtoken", "credential", "credentials",
})


def _invalid():
    raise ValueError("Unsupported or invalid metadata.")


def _pairs(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            _invalid()
        d[k] = v
    return d


def _number(s, cast):
    if len(s) > 32:
        _invalid()
    v = cast(s)
    if isinstance(v, float) and not math.isfinite(v):
        _invalid()
    return v


def _load(data):
    if type(data) is not bytes or not (0 < len(data) <= MAX_DOCUMENT_BYTES):
        _invalid()
    try:
        root = json.loads(data.decode("utf-8"), object_pairs_hook=_pairs,
                          parse_int=lambda s: _number(s, int),
                          parse_float=lambda s: _number(s, float),
                          parse_constant=lambda _: _invalid())
    except (UnicodeError, ValueError, RecursionError):
        raise ValueError("Unsupported or invalid metadata.") from None
    if type(root) is not dict:
        _invalid()
    stack = [(root, 0)]
    count = 0
    while stack:
        node, depth = stack.pop()
        count += 1
        if count > MAX_NODES or depth > MAX_DEPTH:
            _invalid()
        if isinstance(node, dict):
            for k, v in node.items():
                normalized = re.sub(r"[^a-z0-9]", "", k.lower())
                if len(k) > 256 or normalized in _SENSITIVE_FIELDS:
                    _invalid()
                stack.append((v, depth + 1))
        elif isinstance(node, list):
            stack.extend((v, depth + 1) for v in node)
        elif isinstance(node, str):
            if len(node) > 8192 or "-----BEGIN " in node.upper():
                _invalid()
    return root


def _manifest(d):
    if not any(k in d for k in _SCOPES) and not isinstance(d.get("name"), str):
        _invalid()
    records = []
    seen = 0
    for section, scope in _SCOPES.items():
        deps = d.get(section, {})
        if not isinstance(deps, dict):
            _invalid()
        seen += len(deps)
        if seen > MAX_DEPENDENCIES:
            _invalid()
        for lib, ver in sorted(deps.items()):
            if not isinstance(ver, str):
                _invalid()
            if lib in _PACKAGES:
                records.append({"category": "library", "library": lib,
                                "version": ver if _VERSION.fullmatch(ver) else "unknown",
                                "scope": scope})
    return records


_KEY_ALGS = {
    "rsa": "rsa", "rsaencryption": "rsa", "rsa-pss": "rsa", "rsassa-pss": "rsa",
    "ec": "ec", "id-ecpublickey": "ec",   # generic EC does not imply ECDSA
    "ecdsa": "ecdsa", "ecdh": "ecdh", "x25519": "x25519",
    "eddsa": "eddsa", "ed25519": "ed25519", "ed448": "ed448", "dsa": "dsa",
    "dh": "dh", "dhkeyagreement": "dh", "x448": "x448",
    "ml-kem": "ml-kem", "ml-dsa": "ml-dsa", "slh-dsa": "slh-dsa",
}
for _param in ("512", "768", "1024"):
    _KEY_ALGS["ml-kem-" + _param] = "ml-kem"
for _param in ("44", "65", "87"):
    _KEY_ALGS["ml-dsa-" + _param] = "ml-dsa"
for _hash in ("sha2", "shake"):
    for _param in ("128s", "128f", "192s", "192f", "256s", "256f"):
        _KEY_ALGS[f"slh-dsa-{_hash}-{_param}"] = "slh-dsa"
_SIG_ALGS = {k: v for k, v in _KEY_ALGS.items() if v in {"rsa","ecdsa","eddsa","ed25519","ed448","dsa","ml-dsa","slh-dsa"} and k != "rsaencryption"}
_HASHES = {}
for _hash in ("md5", "sha1", "sha224", "sha256", "sha384", "sha512"):
    for _sig, _kind in ((_hash+"withrsaencryption", "rsa"), (_hash+"withrsa", "rsa"),
                        ("ecdsa-with-"+_hash, "ecdsa"), (_hash+"withecdsa", "ecdsa")):
        _SIG_ALGS[_sig] = _kind
        _HASHES[_sig] = _hash


def _typed(d, fields):
    if type(d.get("schema")) is not int or d["schema"] != 1 or set(d) - ({"schema"} | fields):
        _invalid()
    if not any(k in d for k in fields):
        _invalid()


def _token(d, field):
    if field not in d:
        return ""
    value = d[field]
    if not isinstance(value, str) or len(value) > 128 or not value.strip():
        _invalid()
    return value.strip().lower()


def _certificate(d):
    _typed(d, {"public_key_algorithm", "signature_algorithm", "not_after", "key_bits"})
    key = _token(d, "public_key_algorithm")
    sig = _token(d, "signature_algorithm")
    expiry, bits = d.get("not_after"), d.get("key_bits")
    if "not_after" in d:
        if not isinstance(expiry, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", expiry):
            _invalid()
        try:
            date.fromisoformat(expiry)
        except ValueError:
            raise ValueError("Unsupported or invalid metadata.") from None
    if "key_bits" in d and (type(bits) is not int or not 1 <= bits <= 65536):
        _invalid()
    params = {}
    for field, token, lookup in (("subject_parameter",key,_KEY_ALGS),("issuer_parameter",sig,_SIG_ALGS)):
        family = lookup.get(token)
        if family in ("ml-kem","ml-dsa","slh-dsa") and token != family:
            params[field] = token
    return [{"category": "certificate", **params, "algorithm": _KEY_ALGS.get(key, "unknown"),
             "signature_algorithm": _SIG_ALGS.get(sig, "unknown"),
             "signature_hash": _HASHES.get(sig, "unknown"), "not_after": expiry, "key_bits": bits}]


_PROTOCOL = {k.lower(): k for k in ("TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3", "SSH2", "IPsec", "QUIC")}
_AUTH = {k.lower(): k for k in ("mTLS", "certificate", "PSK", "password-based", "OIDC", "SAML")}
_VENDOR = {k.lower(): k for k in ("OpenSSL", "BoringSSL", "LibreSSL", "wolfSSL", "Mbed TLS", "AWS-LC", "Schannel", "OpenSSH")}


def _configuration(d):
    _typed(d, {"protocol", "authentication", "vendor", "algorithms", "groups"})
    record = {"category": "configuration", "protocol": _PROTOCOL.get(_token(d, "protocol"), "unknown"),
             "authentication": _AUTH.get(_token(d, "authentication"), "unknown"),
             "vendor": _VENDOR.get(_token(d, "vendor"), "unknown")}
    for field, convert in (("algorithms", normalize), ("groups", normalize_group)):
        if field in d:
            values = d[field]
            if isinstance(values, str) and field == "groups":
                values = values.split(":")
            if (not isinstance(values, list) or not 1 <= len(values) <= 32 or
                    any(not isinstance(x, str) or not 0 < len(x.strip()) <= 128 for x in values)):
                _invalid()
            record[field] = sorted({convert(x.strip()) for x in values})
    return [record]


def _tls_config(data):
    """A prepared OpenSSL Groups/Curves snippet, not a general config or include loader."""
    if not isinstance(data, bytes) or not 0 < len(data) <= 32768:
        _invalid()
    try:
        lines = data.decode("ascii").splitlines()
    except UnicodeError:
        _invalid()
    if len(lines) > 256 or any(len(l) > 1024 for l in lines):
        _invalid()
    groups = []
    for line in lines:
        if "-----BEGIN" in line.upper():
            _invalid()
        line = line.partition("#")[0].strip()
        if not line or re.fullmatch(r"\[\s*[a-zA-Z0-9_.-]{1,64}\s*\]", line):
            continue
        match = re.fullmatch(r"(?:Groups|Curves)\s*=\s*([A-Za-z0-9_-]+(?::[A-Za-z0-9_-]+)*)", line, re.I | re.ASCII)
        if not match:
            _invalid()  # Never interpret include, environment, file or shell directives.
        groups.extend(match[1].split(":"))
    return _configuration({"schema": 1, "groups": groups})


def parse_document(kind: str, data: bytes) -> list[dict]:
    """Project an authorized JSON document onto a closed set of safe output fields.

    Certificate/configuration exports must contain schema=1. Unrecognized named
    algorithms and version ranges are reported as unknown, never echoed. This
    does not extract secrets, verify certificates or establish runtime usage.
    """
    if kind == "tls-config":
        return _tls_config(data)
    if type(kind) is not str or kind not in ("manifest", "certificate", "configuration"):
        _invalid()
    return {"manifest": _manifest, "certificate": _certificate,
            "configuration": _configuration}[kind](_load(data))
