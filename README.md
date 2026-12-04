# Cipher Rose: find RSA and elliptic-curve crypto in your code before the post-quantum switch

**Max Marin Works · The cipher changes. The meaning remains.**

Cipher Rose is free, open-source software for small teams. Choose Python, JavaScript or TypeScript files, manifests, or prepared settings; your code stays on your computer. Start with the report’s shortlist, then check whether that code or setting is actually in use. You can also review a public HTTPS page you own or have permission to check.

## Why now?

[NIST’s post-quantum standards](https://csrc.nist.gov/Projects/Post-Quantum-Cryptography) cover ways to establish shared secrets (ML-KEM, FIPS 203) and sign information (ML-DSA, FIPS 204; SLH-DSA, FIPS 205). In December 2026, [technology companies backed the move to these standards](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography). [CISA’s migration guide (PDF)](https://www.cisa.gov/sites/default/files/2023-08/Quantum-Readiness%20-%20Migration%20to%20Post-Quantum%20Cryptography_508c.pdf) recommends taking inventory first: find what you rely on before deciding what to change.

## What it flags

For example, `X25519` and `X25519MLKEM768` look similar in a settings file but mean different things: the first is classical key exchange; the second combines it with a post-quantum method. Cipher Rose distinguishes the full names instead of treating both as `X25519`.

| Report label | How to read it |
| --- | --- |
| **QUANTUM-VULNERABLE** | RSA, ECDSA, ECDH, EdDSA (including Ed25519), X25519, classic Diffie–Hellman (DH), or DSA. Check where the system relies on it; this is not a finding that it was compromised. |
| **PQC** | A recognized name for ML-KEM, ML-DSA, or SLH-DSA. Finding the name does not verify the implementation. |
| **HYBRID** | A recognized group such as X25519MLKEM768 combines classical and post-quantum key exchange. This says nothing about how the connection was signed. |
| **SYMMETRIC/HASH** | AES, SHA-2, or SHA-3. These serve a different purpose; for AES-128 the report suggests considering AES-256, not treating the cipher as broken. |
| **UNKNOWN** | There wasn’t enough evidence to identify the algorithm. A library listed in a manifest is not proof that a particular algorithm runs. |

![Sample findings: 3 quantum-vulnerable, 3 PQC, 1 hybrid, 3 symmetric/hash and 2 unknown. Of the fictional files, legacy.certmeta.json has the most classical findings.](docs/post-quantum-summary.png)

[Open the narrow-screen version of this sample](docs/post-quantum-summary-mobile.png).

The labels describe selected evidence, not the whole business. The tool doesn’t prove a deployment is post-quantum ready. One HTTPS handshake alone does not show migration readiness.

## Try it without giving it any of your data

From the directory containing this README, using Python 3.11 or newer:

```
python -B -m cipherrose demo --out my-demo
```

Open `my-demo/index.html` in a browser. The summary is at the top; below it you can see the evidence behind each result. The demo uses only fictional inputs and needs a new output folder. `report.txt` and `report.json` are included alongside HTML. A complete run writes `COMPLETE` last. Or open the pre-generated [synthetic example](example-report/index.html) after downloading the source. No server, login, paid service, or external AI API is needed. On systems where the Python command is `python3`, use that instead.

For a review pipeline, see the [JSON report fields and compatibility notes](docs/report-schema.md).

## Open the desktop app

```
python -B -m cipherrose.picker
```

This opens the desktop app if Python includes Tk and a graphical desktop is available. Choose **View sample report** for a safe first look, **Choose code files** to review local code, or paste an authorized URL and choose **Review website**. Jojo, the optional animated border, can be paused. No package installation or web server is needed for the CLI. This is source, not a signed Windows installer. The commercial logo artwork is not distributed in this edition; the app works with a text header.

## Other commands

```
python -B -m cipherrose feedback --code your_file.py --out new-code-report
python -B -m cipherrose assess --manifest fixtures/synthetic/package.json --out new-inventory
python -B -m cipherrose review --help
python -B -m unittest discover -s tests -v
```

Only the explicitly selected **website** mode requests a remote page. Use a public HTTPS URL you control or have permission to review. It makes one anonymous request; it does not log in, follow redirects or links, execute scripts, or submit forms. File-only analysis and the demonstration run offline. Use a private, stable local folder for inputs and reports; protect any sensitive findings yourself. Never feed it keys, passwords, tokens, customer records, or signed/private URLs.

## What you can and cannot conclude

- The inventory reads selected fields in `package.json`, `*.certmeta.json`, and `*.cryptoconfig.json`. The bundled `fixtures/synthetic/` directory demonstrates each schema.
- The bundled [standards catalog](knowledge/standards-v2.json) is a dated reference snapshot with source URLs, not a live feed. The [original catalog](knowledge/standards-v1.json) remains available. The CLI defaults to its catalog verification date for reproducible assessments; use `--as-of YYYY-MM-DD` to evaluate time-sensitive metadata against a later date.
- The evidence-completeness percentage does not measure safety. A dependency declaration does not prove what actually runs. Website mode can identify hybrid key exchange only when the TLS runtime exposes a recognized negotiated group for that connection. A TLS version alone is not enough, and an empty findings list is not a security pass.
- Reviewing code with fixed checks is not a general security audit or an automatic repair service. Neither the CLI nor the GUI deploys changes or monitors production infrastructure.

## Contents

`cipherrose/` contains application source. `tests/` contains synthetic tests. `fixtures/` and `example-report/` are reproducible, fictional examples. `knowledge/` contains the bundled references. No private repository history, original commercial artwork, installer binaries, customer reports or project operations are supplied. See [the Jojo notice](cipherrose/JOJO-MIT.txt) for that component’s existing license.

## License

Copyright © 2026 Max Marin Works. This source edition is free software under the [GNU General Public License, version 3 only](LICENSE) (`GPL-3.0-only`). You may use, modify and redistribute it under those terms; it comes without warranty. No TTIB account, purchase or onboarding fee is required to use the source. The Jojo component retains its [MIT notice](cipherrose/JOJO-MIT.txt). References to third-party standards do not relicense those documents. No commercial logo artwork or trademark rights are granted by this release.
