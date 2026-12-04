# Reading the post-quantum inventory

## What changed from 0.2.4

Before changing the scanner we checked the public source. Certificate exports recognized RSA, EC (unspecified), ECDSA, ECDH, X25519, Ed25519/Ed448, DSA and named ML-KEM, ML-DSA and SLH-DSA families/parameters. Only RSA/ECDSA/ECDH vs the three standardized PQC families had migration assessment rules. The manifest reader recognized allowlisted packages and version declarations, not algorithms. Config exports recognized protocol, authentication and vendor. Python recognized selected imports, JS/TS recognized a Web Crypto reference; neither established an algorithm call. The HTTPS reader reported TLS version and certificate expiry, not the negotiated group.

The dated classification table is now in [standards-v2.json](../knowledge/standards-v2.json). The original [v1 snapshot](../knowledge/standards-v1.json) is unchanged and readable with `cipherrose assess --catalog 1`. V1 has no five-label table: its new status fields are UNKNOWN, not modern classifications applied retroactively. The inventory retains its report/1 schema identifier and existing fields. The ruleset is inventory-triage/2. Queue comparisons require the same catalog, engine and ruleset; establish a new baseline after upgrading.

## Fields

- `post_quantum_summary.counts` always has five integer counts (zeros included): QUANTUM-VULNERABLE, PQC, HYBRID, SYMMETRIC/HASH, UNKNOWN. These are counts of findings, not files, distinct algorithms, affected customers or vulnerabilities confirmed at runtime.
- Each assessment finding has `pqc_status` and `pqc_relevant`. Only relevant findings enter the counts. A library declaration with no identified algorithm counts once as UNKNOWN. General expiry, syntax, page-shape and accessibility notes have status UNKNOWN as a placeholder and do **not** enter the counts. No matches is not a security pass.
- `algorithm`, when present, identifies an allowlisted family/name or `unknown`. A certificate's subject key, issuer signature and recognized signature digest represent separate roles. A hybrid group counts once; its components are not reported as separate findings. Two independent declarations, even in one file, are not a hybrid.
- `top_files` contains up to five files with quantum-vulnerable findings, sorted by count descending, then stable source ID. Each has `source`, `file`, and `vulnerable_findings`. This is a review order, not a measure of business urgency. No website is presented as a source file. Unknown findings still warrant follow-up; they do not inflate the shortlist.
- The demo uses its real **fictional** fixture names. Private reports normally say input-01, input-02, or File 1, etc. The assessment CLI groups inputs by manifest, certificate, configuration, then TLS config; original order is retained within a type. To show simple basenames in a private report, opt in with `--include-filenames` on `assess` or `feedback --code`. Full paths and source snippets are not exported. Check file names before sharing.

All three modes write `report.json`, `report.txt`, `index.html` and write `COMPLETE` **last**. Source and website quick review also preserve their existing `feedback.json`, `feedback.txt` (byte-identical to the corresponding report exports) and `FEEDBACK-COMPLETE` marker. Read the schema inside the JSON or marker: quick review identifies itself as `cipher-rose.feedback/1`, while metadata inventory uses `cipher-rose.report/1`. The modes share counts and shortlist rules, not an identical evidence structure.

## Example inputs

    python -B -m cipherrose feedback --code fixtures/pqc/rsa.py --code fixtures/pqc/ml-kem.py --include-filenames --out my-code-review
    python -B -m cipherrose assess --tls-config fixtures/pqc/hybrid.cnf --out my-tls-review
    python -B -m cipherrose assess --configuration fixtures/synthetic/edge.cryptoconfig.json --out my-settings-review

The TLS snippet reader accepts prepared OpenSSL `Groups = X25519MLKEM768:X25519` or `Curves` directives; it doesn't process includes or load server configurations. JSON exports can use an `algorithms` list and a `groups` list/colon-separated string. Even a valid setting is not evidence of negotiation.

Website mode only uses the existing, validated connection. When the Python/OpenSSL runtime exposes its negotiated group, the report gives the recognized group and `hybrid_pqc`: true for a known hybrid, false for a known non-hybrid, null if unknown/not exposed. It does not guess from a TLS cipher suite, certificate, version, or page text. The observation covers one connection and **does not establish deployment or migration readiness**.
