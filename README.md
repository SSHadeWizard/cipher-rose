# Project Cipher Rose

**Max Marin Works · The cipher changes. The meaning remains.**

Cipher Rose 0.2.4 is a local review tool for small teams. Give it a public page you’re authorized to review, selected Python/JavaScript/TypeScript files, or prepared cryptographic metadata. It reports what it observed, what it could not establish, and a practical next step. It does **not** execute submitted code, patch websites, certify security, or prove a deployment is post-quantum ready.

## Try it without giving it any of your data

From the directory containing this README, using Python 3.11 or newer:

```
python -B -m cipherrose demo --out my-demo
```

Open `my-demo/index.html`. That is a private, local report based on four fictional inputs. The folder must be new. `report.txt` and `report.json` are included alongside HTML. A complete run writes `COMPLETE` last. Or open the pre-generated [synthetic example](example-report/index.html) after downloading the source. No server, login, paid service, or external AI API is needed. On systems where the Python command is `python3`, use that instead.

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
- The catalog in `knowledge/standards-v1.json` is a dated reference snapshot with source URLs, not a live standards or vulnerability feed. The CLI defaults to its verification date for reproducible assessments; use `--as-of YYYY-MM-DD` to evaluate time-sensitive metadata against a later date.
- The evidence-completeness percentage does not measure safety. A dependency declaration does not prove what actually runs. An HTTPS handshake does not prove migration readiness, and an empty findings list is not a security pass.
- Reviewing code with fixed checks is not a general security audit or an automatic repair service. Neither the CLI nor the GUI deploys changes or monitors production infrastructure.

## Contents

`cipherrose/` contains application source. `tests/` contains synthetic tests. `fixtures/` and `example-report/` are reproducible, fictional examples. `knowledge/` contains the bundled references. No private repository history, original commercial artwork, installer binaries, customer reports or project operations are supplied. See [the Jojo notice](cipherrose/JOJO-MIT.txt) for that component’s existing license.

## License

Copyright © 2026 Max Marin Works. This source edition is free software under the [GNU General Public License, version 3 only](LICENSE) (`GPL-3.0-only`). You may use, modify and redistribute it under those terms; it comes without warranty. No TTIB account, purchase or onboarding fee is required to use the source. The Jojo component retains its [MIT notice](cipherrose/JOJO-MIT.txt). References to third-party standards do not relicense those documents. No commercial logo artwork or trademark rights are granted by this release.
