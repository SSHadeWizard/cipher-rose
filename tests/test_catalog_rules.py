from datetime import date
import json
import unittest
from cipherrose.assess import evaluate
from cipherrose.files import catalog
from cipherrose.importers import parse_document

class CatalogRuleTests(unittest.TestCase):
    def check(self, kind, data):
        self.kb,self.digest = catalog()
        return evaluate([(kind,parse_document(kind,json.dumps(data).encode()))],self.kb,self.digest,date(2026,12,3))

    def test_protocol_deprecation_is_not_a_runtime_claim(self):
        for tls, should_flag in [("TLS1.0",True),("tls1.1",True),("TLS1.2",False),("TLS1.3",False),("other",False)]:
            with self.subTest(tls=tls):
                r=self.check("configuration",{"schema":1,"protocol":tls})
                self.assertEqual("rfc8996" in r["references"],should_flag)
                self.assertEqual(r["readiness"]["deployment_status"],"not demonstrated")

    def test_fips_parameters_are_separate_and_allowlisted(self):
        a=self.check("certificate",{"schema":1,"public_key_algorithm":"ML-DSA-65","signature_algorithm":"ML-DSA-44"})
        ev=a["observations"][0]["evidence"]
        self.assertEqual((ev["subject_parameter"],ev["issuer_parameter"]),("ml-dsa-65","ml-dsa-44"))
        b=self.check("certificate",{"schema":1,"public_key_algorithm":"ML-DSA-65-secret"})
        self.assertNotIn("subject_parameter",b["observations"][0]["evidence"])
        self.assertNotIn("secret",json.dumps(b))

    def test_projection_digest_excludes_discarded_data(self):
        d={"name":"fixture","dependencies":{"jose":"1.2.3"}}
        a=self.check("manifest",d)["sources"][0]
        self.assertEqual(a,self.check("manifest",{**d,"name":"different-private-name"})["sources"][0])
        self.assertNotEqual(a,self.check("manifest",{**d,"dependencies":{"jose":"1.2.4"}})["sources"][0])
