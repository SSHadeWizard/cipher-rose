import json
import unittest

from cipherrose.importers import MAX_DOCUMENT_BYTES, parse_document


def fields(kind, obj):
    return parse_document(kind, json.dumps(obj).encode("utf-8"))


class ManifestTests(unittest.TestCase):
    def test_allowlist_and_scopes(self):
        doc = {"name": "synthetic-private-project", "dependencies": {"unlisted": "3.1.0", "node-forge": "1.3.1"},
               "optionalDependencies": {"@noble/post-quantum": "0.5.0"}, "devDependencies": {"jose": "^6.0.0"}}
        self.assertEqual(fields("manifest", doc), [
            {"category": "library", "library": "node-forge", "version": "1.3.1", "scope": "direct"},
            {"category": "library", "library": "@noble/post-quantum", "version": "0.5.0", "scope": "optional"},
            {"category": "library", "library": "jose", "version": "unknown", "scope": "development"}])

    def test_repository_versions_and_free_text_never_echoed(self):
        for v in ("git+https://user:synthetic@example.invalid/repo", "latest", "1.2.3+synthetic", "1.2.3-rc.1",
                  "01.2.3", "١.٢.٣", "1.2", "file:../../private-dir", "1.2.3\n"):
            with self.subTest(v=v):
                self.assertEqual(fields("manifest", {"dependencies": {"node-forge": v}})[0]["version"], "unknown")

    def test_empty_or_unrecognized_dependency_declarations(self):
        self.assertEqual(fields("manifest", {"name": "test"}), [])
        self.assertEqual(fields("manifest", {"dependencies": {"unlisted": "1.1.0"}}), [])
        with self.assertRaises(ValueError):
            fields("manifest", {"somethingElse": "test"})

    def test_aggregate_dependency_limit(self):
        part = {f"p{i}": "1.0.0" for i in range(513)}
        with self.assertRaises(ValueError):
            fields("manifest", {"dependencies": part, "devDependencies": part})

    def test_determinism_within_sections(self):
        deps = {"tweetnacl": "1.0.0", "@noble/curves": "1.0.0"}
        self.assertEqual(fields("manifest", {"dependencies": deps}),
                         fields("manifest", {"dependencies": dict(reversed(list(deps.items()))) }))


class CertificateTests(unittest.TestCase):
    def test_public_metadata_only(self):
        [row] = fields("certificate", {"schema": 1, "public_key_algorithm": "RSA", "signature_algorithm":
                        "sha256WithRSAEncryption", "not_after": "2029-05-15", "key_bits": 2048})
        self.assertEqual(row, {"category": "certificate", "algorithm": "rsa", "signature_algorithm": "rsa",
                              "signature_hash": "sha256", "not_after": "2029-05-15", "key_bits": 2048})

    def test_unknown_public_data_does_not_leak(self):
        [row] = fields("certificate", {"schema": 1, "public_key_algorithm": "unrecognized-sensitive-string"})
        self.assertEqual(row["algorithm"], "unknown")
        self.assertNotIn("unrecognized-sensitive-string", repr(row))
        self.assertIsNone(row["key_bits"])
        self.assertIsNone(row["not_after"])

    def test_algorithm_roles_not_collapsed(self):
        [one] = fields("certificate", {"schema": 1, "public_key_algorithm": "id-ecPublicKey",
                                       "signature_algorithm": "ecdsa-with-SHA384"})
        self.assertEqual((one["algorithm"], one["signature_algorithm"], one["signature_hash"]), ("ec","ecdsa","sha384"))
        for alg in ("ML-KEM-768", "ML-DSA-65", "SLH-DSA-SHA2-128s"):
            [r] = fields("certificate", {"schema": 1, "public_key_algorithm": alg, "signature_algorithm": alg})
            expected = {"ML-KEM-768":"ml-kem", "ML-DSA-65":"ml-dsa", "SLH-DSA-SHA2-128s":"slh-dsa"}[alg]
            self.assertEqual(r["algorithm"], expected)
            self.assertEqual(r["signature_algorithm"], "unknown" if expected=="ml-kem" else expected)

    def test_excluded_metadata_fields_fail_closed(self):
        for f in ("serial", "subject", "subjectAltName", "issuer", "publicKey", "contents"):
            with self.subTest(f=f), self.assertRaises(ValueError) as exc:
                fields("certificate", {"schema": 1, "public_key_algorithm":"RSA", f: "SENTINEL"})
            self.assertEqual(str(exc.exception), "Unsupported or invalid metadata.")

    def test_invalid_optional_fields_and_schema(self):
        for changes in ({"not_after":"2026-02-29"}, {"not_after":"2028-01-02T00:00:00Z"},
                        {"not_after":None}, {"key_bits":True}, {"key_bits":0}, {"key_bits":65537},
                        {"public_key_algorithm":[]}, {"schema":True}, {"schema":2}, {"schema":"1"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                fields("certificate", {"schema":1,"public_key_algorithm":"RSA",**changes})


class ConfigurationAndBoundaryTests(unittest.TestCase):
    def test_configuration_with_no_custom_vendor_or_host_names(self):
        self.assertEqual(fields("configuration", {"schema":1,"protocol":"tls1.3","authentication":"mtls","vendor":"openssl"}),
                         [{"category":"configuration","protocol":"TLS1.3","authentication":"mTLS","vendor":"OpenSSL"}])
        [r] = fields("configuration", {"schema":1,"vendor":"private organization"})
        self.assertEqual((r["vendor"], r["protocol"], r["authentication"]), ("unknown","unknown","unknown"))
        with self.assertRaises(ValueError):
            fields("configuration", {"schema":1,"host":"example.invalid"})

    def test_unsupported_input_types(self):
        for kind, raw in (([],b'{}'), ("../certificate", b'{}'), ("manifest", "not bytes"),
                          ("manifest", b'[]'), ("certificate", b'{"schema":1}'),
                          ("manifest", b'{"dependencies":null}'), ("manifest", b'{"dependencies":{"jose":false}}')):
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                parse_document(kind, raw)

    def test_no_credentials_echo_on_rejection(self):
        for raw in (b'{"name":"demo","config":{"api_key":"SENTINEL"}}',
                    b'{"name":"demo","scripts":{"print":"-----BEGIN PRIVATE KEY----- SENTINEL"}}',
                    b'-----BEGIN PRIVATE KEY----- SENTINEL \xff', b'{"name":"SENTINEL"',
                    b'{"name":"demo","config":{"Cookie":"SENTINEL"}}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError) as exc:
                parse_document("manifest", raw)
            self.assertEqual(str(exc.exception), "Unsupported or invalid metadata.")

    def test_duplicate_keys_nonnumeric_constants_and_excessive_documents(self):
        bad = [b'{"name":"demo","name":"other"}', b'{"dependencies":{"jose":"1.0.0","jose":"2.0.0"}}',
               b'{"name":"demo","x":NaN}', b'{"name":"demo","x":1e9999}',
               b'{"name":"demo","x":'+b'9'*130+b'}',
               b'{"name":"demo","x":'+b'['*40+b'0'+b']'*40+b'}',
               b'{"name":"demo","x":['+b'0,'*8200+b'0]}', b'x'*(MAX_DOCUMENT_BYTES+1)]
        for raw in bad:
            with self.subTest(n=len(raw)), self.assertRaises(ValueError) as exc:
                parse_document("manifest", raw)
            self.assertEqual(str(exc.exception), "Unsupported or invalid metadata.")
