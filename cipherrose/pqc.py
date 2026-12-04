"""Closed vocabulary for static evidence. A matched name is not a deployed algorithm."""

_NAMES = {}


def _add(algorithm, *aliases):
    for name in (algorithm, *aliases):
        _NAMES[name.lower()] = algorithm


for _id in ("rsa", "ecdsa", "ecdh", "eddsa", "ed25519", "ed448", "x25519", "x448", "dh", "dsa",
            "ml-kem", "ml-dsa", "slh-dsa", "x25519mlkem768", "secp256r1mlkem768",
            "secp384r1mlkem1024", "aes", "sha2", "sha3", "unknown"):
    _add(_id)
_add("rsa", "rsa-pss", "rsassa-pss", "rsa-oaep", "rsassa-pkcs1-v1_5", "rsaencryption")
_add("dh", "diffie-hellman", "dhkeyagreement")
_add("ecdh", "ecdhe")
_add("sha2", "sha-2")
_add("sha3", "sha-3")
for _size in (224, 256, 384, 512):
    _add(f"sha{_size}", f"sha-{_size}", f"sha2-{_size}")
    _add(f"sha3-{_size}", f"sha3_{_size}")
for _size in (128, 192, 256):
    _add(f"aes-{_size}", f"aes{_size}", *(f"aes-{_size}-{m}" for m in ("gcm", "cbc", "ctr")))
_add("aes", "aes-gcm", "aes-cbc", "aes-ctr", "aes-kw")
for _family, _sizes in (("ml-kem", (512, 768, 1024)), ("ml-dsa", (44, 65, 87))):
    for _size in _sizes:
        _add(_family, f"{_family}-{_size}", f"{_family.replace('-', '')}{_size}",
             f"{_family.replace('-', '_')}{_size}")
for _hash in ("sha2", "shake"):
    for _param in ("128s", "128f", "192s", "192f", "256s", "256f"):
        _add("slh-dsa", f"slh-dsa-{_hash}-{_param}", f"slh_dsa_{_hash}_{_param}", f"slhdsa{_hash}{_param}")

_GROUPS = {name: name for name in (
    "x25519", "x448", "x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024")}
_GROUPS.update({f"mlkem{n}": "ml-kem" for n in (512, 768, 1024)})
_GROUPS.update({name: "ecdh" for name in (
    "secp256r1", "secp384r1", "secp521r1", "prime256v1", "p-256", "p-384", "p-521")})
_GROUPS.update({f"ffdhe{n}": "dh" for n in (2048, 3072, 4096, 6144, 8192)})


def normalize(name):
    """Exact allowlisted algorithm names only; never echo an unknown input."""
    return _NAMES.get(name.lower(), "unknown") if isinstance(name, str) and name.isascii() else "unknown"


def normalize_group(name):
    """Key-exchange context only: do not guess from cipher suites or substrings."""
    return _GROUPS.get(name.lower(), "unknown") if isinstance(name, str) and name.isascii() else "unknown"


def classify(algorithm, kb):
    canonical = normalize(algorithm)
    for label, members in kb.get("pqc_classification", {}).items():
        if canonical in members:
            return label
    return "UNKNOWN"
