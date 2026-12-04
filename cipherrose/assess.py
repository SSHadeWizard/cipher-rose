"""Pure, deterministic assessment. Inputs have already passed a typed importer."""
from datetime import date
import hashlib
import json

RULESET = "inventory-triage/1"
SCOPE = ("The score measures available evidence, not cryptographic strength, regulatory "
         "compliance or permission to migrate. No runtime, key material or peer was inspected.")


def evaluate(sources, kb, digest, as_of):
    if type(as_of) is not date:
        raise ValueError("An evaluation date is required.")
    algs = {a["id"]: a for a in kb["algorithms"]}
    rows, inputs, earned, possible = [], [], 0, 0
    for idx, (kind, records) in enumerate(sources, 1):
        origin = f"input-{idx:02d}"
        # Hash only the allowed projection, never the input file or any discarded field.
        canonical = json.dumps([kind, records], separators=(",", ":"), sort_keys=True).encode("utf-8")
        inputs.append({"id": origin, "type": kind, "observations": len(records),
                       "projection_sha256": hashlib.sha256(canonical).hexdigest()})
        for n, record in enumerate(records, 1):
            cat = record["category"]
            findings = []
            def note(code, basis, priority, message, action, complexity, reference=None):
                findings.append(dict(code=code, basis=basis, priority=priority, explanation=message,
                                     next_action=action, complexity=complexity, reference=reference))
            if cat == "library":
                fields = {"known library": True, "exact declared version": record["version"] != "unknown"}
                note("DEP-DECL", "confirmed-in-export", "investigate",
                     "A manifest declares this package. Installation, enabled primitives and runtime use are unknown.",
                     "Ask the build owner for a sanitized resolved dependency and provider record.",
                     "Low for a declaration; migration effort unknown.")
            elif cat == "certificate":
                fields = {"subject key family": record["algorithm"] != "unknown",
                          "issuer signature family": record["signature_algorithm"] != "unknown",
                          "end date": bool(record["not_after"])}
                for key, label in (("algorithm", "subject public key"), ("signature_algorithm", "issuer signature")):
                    alg = algs.get(record[key])
                    if not alg:
                        note("ALG-UNKNOWN-"+key, "unknown", "investigate", f"No reviewed catalog rule for the {label}.",
                             "Request the profile or OID and review the catalog; do not treat unmatched data as safe.",
                             "Unknown until the certificate profile is identified.")
                    elif alg["status"] == "classical-transition":
                        note("ALG-CLASSICAL-"+key, "inferred", "plan",
                             f"The export identifies {alg['label']} for the {label}; the catalog flags this family for transition planning.",
                             "Identify issuers, consumers, data lifetime and vendor migration support. Verify before changing anything.",
                             "Potentially multi-party; actual effort unknown.", alg["source"])
                    elif alg["status"] == "pqc-standardized":
                        note("ALG-PQC-"+key, "confirmed-in-export", "verify",
                             f"The {label} names {alg['label']}, a standardized {alg['role']} family. An exported parameter label does not verify the implementation or peer support.",
                             "Verify the exact profile, implementation and peer compatibility in an isolated lab.",
                             "Interoperability test needed.", alg["source"])
                    else:
                        note("ALG-UNASSESSED-"+key, "unknown", "investigate",
                             f"No assessment rule for this catalog status in the {label} role.",
                             "Review the catalog entry and operation with the owner. No automatic substitution.",
                             "Unknown until policy review.", alg["source"])
                if record["not_after"]:
                    end = date.fromisoformat(record["not_after"])
                    if end < as_of:
                        note("CERT-END", "confirmed-in-export", "review first",
                             "The supplied end date precedes the evaluation date; deployment and trust are not established.",
                             "Ask the certificate owner whether this is an active dependency before planning renewal.",
                             "Low to confirm status; renewal complexity unknown.")
                    elif end == as_of:
                        note("CERT-END-DAY", "unknown", "review first", "End date is today; no time of day was exported.",
                             "Check the exact expiry time and inventory owner.", "Low to verify.")
            elif cat == "configuration":
                fields = {name: record[name] != "unknown" for name in ("protocol", "authentication", "vendor")}
                if record["protocol"] in ("TLS1.0", "TLS1.1"):
                    note("CFG-TLS-LEGACY", "confirmed-in-export", "review first",
                         "The export specifies a TLS version deprecated by RFC 8996. No live negotiation was observed.",
                         "Confirm whether the setting is active and identify dependent peers before proposing a controlled upgrade.",
                         "Peer coordination may be needed.", "rfc8996")
                note("CFG-DECL", "confirmed-in-export", "investigate",
                     "Configuration metadata describes intended settings, not a negotiated connection.",
                     "Verify provider build, peer support, negotiated group and authentication separately using approved lab evidence.",
                     "Requires a compatible peer or vendor evidence.", "rfc10024" if record["protocol"] == "TLS1.3" else None)
            else:
                raise ValueError("Unsupported evidence type.")
            fields["independent runtime or peer evidence"] = False
            count = sum(fields.values())
            earned += count
            possible += len(fields)
            rows.append(dict(id=f"{origin}/{n:02d}", source=origin, evidence=record, checks=fields,
                             observed=count, possible=len(fields), findings=findings))
    return {"schema": "cipher-rose.report/1", "ruleset": RULESET, "evaluation_date": as_of.isoformat(),
            "catalog": {"version": kb["version"], "verified_on": kb["verified_on"], "sha256": digest},
            "sources": inputs, "observations": rows,
            "readiness": {"evidence_checks_met": earned, "evidence_checks_possible": possible,
                          "evidence_percent": (100 * earned // possible) if possible else None,
                          "unmatched_inputs": sum(not s["observations"] for s in inputs),
                          "deployment_status": "not demonstrated", "interpretation": SCOPE},
            "references": {x["id"]:x["url"] for x in kb["sources"] if any(
                f["reference"] == x["id"] for row in rows for f in row["findings"])}}
