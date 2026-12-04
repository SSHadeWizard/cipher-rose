"""Offline tests: a negotiated group belongs to one already verified TLS socket."""
import io
import json
import socket
import ssl
import sysconfig
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, Mock, patch

from cipherrose import feedback, website


class NegotiatedGroup(unittest.TestCase):
    def test_native_tls_handshake_over_memory_only(self):
        # Public CPython test fixture, NOT a credential from the operator. No
        # bundled key or network required. Some distributions omit lib/test.
        cert = Path(sysconfig.get_path("stdlib")) / "test" / "certdata" / "keycert.pem"
        if not cert.is_file():
            self.skipTest("This Python distribution does not ship CPython TLS test data")
        client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        client_ctx.load_verify_locations(cafile=str(cert))
        server_ctx.load_cert_chain(str(cert))
        expected = "UNKNOWN"
        if hasattr(client_ctx, "set_groups") and ssl.OPENSSL_VERSION_INFO >= (3, 2):
            # Exercise a native hybrid where supported by the TLS provider;
            # otherwise exercise native classical observation.
            for wanted, label in (("X25519MLKEM768", "HYBRID"), ("X25519", "QUANTUM-VULNERABLE")):
                try:
                    client_ctx.set_groups(wanted)
                    server_ctx.set_groups(wanted)
                except (ValueError, NotImplementedError, ssl.SSLError):
                    continue
                expected = label
                break
        ci, co, si, so = (ssl.MemoryBIO() for _ in range(4))
        client = client_ctx.wrap_bio(ci, co, server_hostname="localhost")
        server = server_ctx.wrap_bio(si, so, server_side=True)
        completed = set()
        for _ in range(20):
            for peer, outgoing, receiver in ((client, co, si), (server, so, ci)):
                if peer not in completed:
                    try:
                        peer.do_handshake()
                    except ssl.SSLWantReadError:
                        pass
                    else:
                        completed.add(peer)
                if outgoing.pending:
                    receiver.write(outgoing.read())
            if len(completed) == 2:
                break
        self.assertEqual({client, server}, completed)
        self.assertTrue(client.getpeercert())
        group = website._read_group(client)
        page = website._Page(200, client.version(), 2_000_000_000, None, group)
        evidence = website._group_finding(page, website.catalog()[0])
        self.assertEqual(expected, evidence["pqc_status"])

    def test_group_lookup_never_infers_from_cipher_certificate_or_offered_groups(self):
        # A Python runtime without SSLSocket.group, despite a modern version /
        # AES suite and text saying "hybrid", must produce no group evidence.
        older = Mock(spec=["cipher", "getpeercert", "shared_ciphers", "version"])
        self.assertIsNone(website._read_group(older))
        self.assertEqual([], older.mock_calls)
        for unavailable in (NotImplementedError(), ssl.SSLError(), ValueError()):
            s = Mock(spec=["group"])
            s.group.side_effect = unavailable
            self.assertIsNone(website._read_group(s))
            s.group.assert_called_once_with()

    def test_only_actual_allowlisted_negotiations_are_classified(self):
        cases = (
            ("X25519MLKEM768", "HYBRID", True),
            ("SecP256r1MLKEM768", "HYBRID", True),
            ("SecP384r1MLKEM1024", "HYBRID", True),
            ("X25519", "QUANTUM-VULNERABLE", False),
            ("prime256v1", "QUANTUM-VULNERABLE", False),
            ("ffdhe3072", "QUANTUM-VULNERABLE", False),
            ("MLKEM768", "PQC", False),
            ("X25519MLKEM768Experimental", "UNKNOWN", None),
            ("TLS_AES_256_GCM_SHA384", "UNKNOWN", None),
            (None, "UNKNOWN", None),
        )
        for group, label, hybrid in cases:
            with self.subTest(group=group), patch.object(website, "_fetch", return_value=(
                    200, "TLSv1.3", 2_000_000_000, b"<h1>X25519MLKEM768</h1>", group)) as fetch:
                result = website.analyze_website("example.org")
                fetch.assert_called_once_with("example.org", "/")
                findings = [f for f in result["findings"] if "pqc_status" in f]
                self.assertEqual(1, len(findings))
                item = findings[0]
                self.assertEqual(label, item["pqc_status"])
                self.assertIs(hybrid, item["hybrid_pqc"])
                self.assertEqual(group if label != "UNKNOWN" else None, item["negotiated_group"])
                self.assertIn("not proof of migration readiness", item["detail"])
                if group and label == "UNKNOWN":
                    self.assertNotIn(group, json.dumps(item))

    def test_inconsistent_protocol_and_unavailable_group_are_not_hybrid(self):
        for capture in ((200, "TLSv1.2", 2_000_000_000, None, "X25519MLKEM768"),
                        (200, "TLSv1.3", 2_000_000_000, None)):
            with patch.object(website, "_fetch", return_value=capture):
                result = website.analyze_website("example.org")
            item, = [f for f in result["findings"] if "pqc_status" in f]
            self.assertEqual("UNKNOWN", item["pqc_status"])
            self.assertIsNone(item["hybrid_pqc"])
            self.assertIsNone(item["negotiated_group"])

    def test_group_comes_from_same_verified_fetch_without_an_extra_request(self):
        # Execute the real connection path; mock the two ends rather than
        # opening a socket or relying on an external website.
        tcp, secured, ctx = MagicMock(), MagicMock(), MagicMock()
        tcp.__enter__.return_value = tcp
        ctx.wrap_socket.return_value.__enter__.return_value = secured
        secured.version.return_value = "TLSv1.3"
        secured.group.return_value = "X25519MLKEM768"
        secured.getpeercert.return_value = {"notAfter": "Jan 24 04:21:36 2043 GMT"}
        secured.makefile.return_value = io.BytesIO(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\n\r\n")
        with TemporaryDirectory() as td, patch.object(website, "public_address", return_value=(
                socket.AF_INET, ("93.184.216.34", 443))) as resolve, patch.object(
                website.socket, "socket", return_value=tcp) as sock, patch.object(
                website.ssl, "SSLContext", return_value=ctx) as context:
            path, _ = feedback.run_feedback(Path(td) / "page", url="example.org/")
            report = json.loads((path.parent / "feedback.json").read_bytes())
            found, = [f for f in report["inputs"][0]["findings"] if "hybrid_pqc" in f]
            self.assertEqual("HYBRID", found["pqc_status"])
            self.assertIn("X25519MLKEM768", path.read_text(encoding="utf-8"))
        resolve.assert_called_once_with("example.org")
        context.assert_called_once_with(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_default_certs.assert_called_once_with()
        sock.assert_called_once_with(socket.AF_INET, socket.SOCK_STREAM)
        tcp.connect.assert_called_once_with(("93.184.216.34", 443))
        ctx.wrap_socket.assert_called_once_with(tcp, server_hostname="example.org")
        secured.sendall.assert_called_once()
        secured.group.assert_called_once_with()
        secured.cipher.assert_not_called()


if __name__ == "__main__":
    unittest.main()
