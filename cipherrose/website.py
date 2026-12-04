"""One operator-selected public HTTPS page. No traversal, redirects, scripts or credentials."""
import http.client
import ipaddress
import re
import socket
import ssl
import threading
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import NamedTuple
from urllib.parse import urlsplit

from .files import catalog
from .pqc import classify, normalize_group

LIMIT = 1024 * 1024
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z", re.ASCII)


def target(value):
    value = value.strip()
    if (not value or len(value) > 2048 or not value.isascii() or
            any(ord(c) <= 32 or ord(c) == 127 or c in "\\@?%" for c in value)):
        raise ValueError("Use a public HTTPS address without credentials or tracking parameters.")
    u = urlsplit(value if "://" in value else "https://" + value)
    host = u.hostname or ""
    if (u.scheme != "https" or u.netloc.lower() != host or "." not in host or len(host) > 253
            or not all(_LABEL.fullmatch(part) for part in host.split("."))
            or not re.fullmatch(r"[a-z]{2,63}|xn--[a-z0-9-]{2,59}", host.split(".")[-1])
            or host.endswith((".localhost", ".local", ".internal", ".test", ".invalid", ".example", ".onion", ".arpa"))
            or not re.fullmatch(r"[/a-zA-Z0-9._~!$&'()*+,;=:-]*", u.path)
            or u.fragment and not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9:_.-]{0,95}", u.fragment)):
        raise ValueError("Use a public HTTPS hostname and optional page path, without a port or login.")
    return host, u.path or "/", u.fragment


def public_address(host):
    try:
        rows = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except OSError:
        raise ValueError("The hostname could not be resolved. Check the address or your connection.") from None
    answers = []
    for family, _, _, _, sockaddr in rows:
        ip = ipaddress.ip_address(sockaddr[0])
        if (family not in (socket.AF_INET, socket.AF_INET6) or not ip.is_global or
                ip.is_multicast or ip.is_reserved or ip.is_loopback or ip.is_link_local or
                ip.is_unspecified or (ip.version == 6 and (ip.ipv4_mapped or ip.sixtofour or
                ip.teredo or "%" in str(ip) or ip in ipaddress.ip_network("64:ff9b::/96") or
                ip in ipaddress.ip_network("64:ff9b:1::/48")))):
            raise ValueError("Refused: the name resolves to a non-public or special-purpose address.")
        answers.append((family, sockaddr))
    if not answers:
        raise ValueError("No usable public address was returned.")
    # Choose one public address, prefer IPv4 on desktops without IPv6 routing.
    return min(answers, key=lambda row: row[0] != socket.AF_INET)


class _Page(NamedTuple):
    status: int
    tls: str
    expiry: float
    body: bytes | None
    group: str | None = None


def _read_group(secured):
    """Read the negotiated group from this socket only, never start a second handshake.

    SSLSocket.group is optional (Python 3.15+, OpenSSL 3.2+). Version, cipher
    suite, certificate, advertised groups and HTTP headers are not substitutes.
    """
    getter = getattr(secured, "group", None)
    if callable(getter):
        try:
            value = getter()
        except (NotImplementedError, OSError, ValueError):
            return None
        if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", value):
            return value
    return None


def _fetch(host, path):
    family, address = public_address(host)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_default_certs()
    with socket.socket(family, socket.SOCK_STREAM) as raw:
        raw.settimeout(8)
        raw.connect(address)  # numeric sockaddr from validated resolution; no second lookup
        with context.wrap_socket(raw, server_hostname=host) as secured:
            def stop():
                try:
                    secured.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            timer = threading.Timer(12, stop)
            timer.daemon = True
            timer.start()
            try:
                tls = secured.version()
                expiry = ssl.cert_time_to_seconds(secured.getpeercert()["notAfter"])
                group = _read_group(secured)
                secured.sendall((f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
                                 "User-Agent: CipherRose/0.2 (single-page review)\r\n"
                                 "Accept: text/html\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n").encode("ascii"))
                with http.client.HTTPResponse(secured) as resp:
                    resp.begin()
                    mime = resp.headers.get_content_type() if "Content-Type" in resp.headers else ""
                    scan = resp.status == 200 and mime == "text/html" and resp.headers.get("Content-Encoding", "identity").lower() == "identity"
                    body = resp.read(LIMIT + 1) if scan else None
                    if scan and resp.length is not None and resp.length > 0 and len(body) <= LIMIT:
                        raise ValueError("The server closed the response early. No full-page result was saved.")
                    return _Page(resp.status, tls, expiry, body, group)
            finally:
                timer.cancel()


class Shape(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.lang = self.mobile = self.intitle = self.title = self.base_href = False
        self.headings = self.images = self.missing_alt = 0
        self.ids, self.fragments = set(), set()

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "base" and a.get("href"):
            self.base_href = True
        if tag == "html":
            self.lang |= bool((a.get("lang") or "").strip())
        if tag == "title":
            self.intitle = True
        if tag == "meta" and (a.get("name") or "").lower() == "viewport":
            self.mobile |= bool(a.get("content"))
        if tag == "h1":
            self.headings += 1
        if tag == "img":
            self.images += 1
            self.missing_alt += "alt" not in a
        if a.get("id"):
            self.ids.add(a["id"])
        if tag == "a":
            if a.get("name"):
                self.ids.add(a["name"])
            href = a.get("href") or ""
            if re.fullmatch(r"#[A-Za-z][\w:.-]*", href):
                self.fragments.add(href[1:])

    def handle_endtag(self, tag):
        if tag == "title":
            self.intitle = False

    def handle_data(self, data):
        self.title |= self.intitle and bool(data.strip())


def finding(level, title, detail):
    return {"level": level, "title": title, "detail": detail}


def _group_finding(page, kb):
    alg = normalize_group(page.group) if page.group else "unknown"
    label = classify(alg, kb)
    # The currently recognized hybrid groups are TLS 1.3 profiles. Discard
    # inconsistent metadata rather than attributing a hybrid to TLS 1.2.
    if label == "HYBRID" and page.tls != "TLSv1.3":
        alg, label = "unknown", "UNKNOWN"
    known = label in {"HYBRID", "PQC", "QUANTUM-VULNERABLE"}
    group = page.group if known else None
    if known:
        detail = {"HYBRID": "This connection used hybrid post-quantum key exchange.",
                  "PQC": "This connection used a recognized standalone post-quantum group, not a hybrid.",
                  "QUANTUM-VULNERABLE": "This connection used a classical group, not a hybrid."}[label]
        title = f"Negotiated key exchange: {group}"
    else:
        title = "Negotiated key exchange: unknown"
        detail = ("The negotiated group is not recognized by this catalog."
                  if page.group else "This TLS runtime did not expose a negotiated group.")
    return {**finding("info", title, detail + " One HTTPS handshake is not proof of migration readiness."),
            "algorithm": alg, "pqc_status": label, "negotiated_group": group,
            "hybrid_pqc": (label == "HYBRID") if known else None}


def analyze_website(value):
    host, path, fragment = target(value)
    kb, _ = catalog()
    try:
        # A four-field legacy capture contains no negotiated group.
        page = _Page(*_fetch(host, path))
    except ssl.SSLCertVerificationError:
        raise ValueError("HTTPS certificate verification failed. Check hostname, date and certificate chain; verification was not bypassed.") from None
    except (OSError, http.client.HTTPException):
        raise ValueError("The HTTPS request did not finish. Check connectivity; no downgrade or retry was made.") from None
    status, tls, expiry, body = page[:4]
    expires = datetime.fromtimestamp(expiry, timezone.utc)
    days = (expires - datetime.now(timezone.utc)).days
    results = [finding("review" if days < 30 else "good", f"Verified HTTPS connection · {tls}",
                       f"Certificate expires {expires.date().isoformat()} UTC. " +
                       ("Confirm renewal is scheduled." if days < 30 else "This is one connection, not proof of every server configuration.")),
               _group_finding(page, kb)]
    limits = ["One public response only. No links followed, scripts run, forms submitted or accounts used.",
              "This does not test application source, checkout, assistive technology behavior, PQC readiness or compliance."]
    if status != 200:
        why = "Use the final public URL if you want its page reviewed; redirects are not followed." if 300 <= status < 400 else "Confirm this is the intended public page."
        results.append(finding("review", f"Page returned HTTP {status}", why))
    elif body is None:
        results.append(finding("info", "Page structure not inspected", "Select a public HTML page served without compression for this pilot."))
    else:
        cropped = len(body) > LIMIT
        shape = Shape()
        try:
            shape.feed(body[:LIMIT].decode("utf-8", errors="replace"))
            shape.close()
        except (ValueError, AssertionError):
            cropped = True
        if cropped:
            results.append(finding("info", "Partial page only", "Page exceeded the reader limit or contained malformed markup. Missing features are not scored."))
        for present, title, tip in (
                (shape.title, "Page title", "Set a descriptive <title> so visitors can identify their tab."),
                (shape.lang, "Document language", "Add the correct lang attribute on <html> for screen readers."),
                (shape.mobile, "Mobile viewport", "Check the viewport setting on a real phone."),
                (shape.headings > 0, "Main heading", "Give the page a meaningful H1.")):
            if present:
                results.append(finding("good", title + " found", "Present in the returned HTML; quality still needs human review."))
            elif not cropped:
                results.append(finding("review", title + " not found in HTML", tip))
        if shape.missing_alt:
            results.append(finding("review", f"{shape.missing_alt} image(s) missing an alt attribute", "Describe informative images; use empty alt text for decorative images."))
        if fragment:
            if fragment in shape.ids:
                results.append(finding("good", "Requested section found", "The pasted link names a section present in this page’s HTML."))
            elif not cropped:
                results.append(finding("review", "Requested section not found in the returned HTML", "Open this exact link and confirm it lands on the intended offer. If not, correct the link or add a matching section ID. A script might supply it after load."))
            else:
                results.append(finding("info", "Requested section not established", "This page could not be read in full. Verify the section in a browser."))
        if not cropped and not shape.base_href and shape.fragments - shape.ids:
            results.append(finding("review", f"{len(shape.fragments - shape.ids)} same-page target(s) not found in HTML", "Check the page’s # links on desktop and mobile. JavaScript may supply targets after load."))
    return {"label": host, "kind": "public website", "findings": results, "limitations": limits}
