import unittest
from cipherrose.importers import parse_document


class ExpoDeclarationTests(unittest.TestCase):
    def test_exact_mobile_dependencies_are_declarations_only(self):
        r = parse_document("manifest", b'{"dependencies":{"expo-crypto":"58.0.8","expo-secure-store":"58.0.3","unlisted":"0.0.1"}}')
        self.assertEqual(r, [
            {"category":"library","library":"expo-crypto","version":"58.0.8","scope":"direct"},
            {"category":"library","library":"expo-secure-store","version":"58.0.3","scope":"direct"},
        ])

    def test_ranges_never_establish_an_installed_mobile_version(self):
        r = parse_document("manifest", b'{"devDependencies":{"expo-crypto":"^58.0.8"}}')
        self.assertEqual((r[0]["version"],r[0]["scope"]),("unknown","development"))
