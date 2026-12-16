# 🦉 OWpConfX

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0c10?style=flat-square"/>
  <img src="https://img.shields.io/badge/Category-OWeb-blue?style=flat-square"/>
  <img src="https://img.shields.io/badge/License-Source_by_2027-red?style=flat-square"/>
  <img src="https://img.shields.io/badge/Part%20of-OwlSec%20Toolkit-7b5ea7?style=flat-square"/>
  <img src="https://img.shields.io/badge/Version-1.0-cyan?style=flat-square"/>
</p>

> **OWpConfX** — WordPress Installation Configuration Auditor

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

---

## 📌 Overview


OWpConfX is an offline, read-only WordPress configuration and deployment auditor that parses wp-config.php via a safe tokenizer (never executing PHP) alongside .htaccess and server rules. It checks security keys/salts, database credentials, debug exposure, file-permission posture, dangerous constants and known hardening gaps. Secrets are masked, findings are mapped to CWE and MITRE ATT&CK, and reports export to TXT, Markdown, JSON, CSV or SARIF.

---

## ✨ Features


- Safe wp-config.php tokenizer (no PHP execution) plus .htaccess and server-rule review
- Security keys/salts checks: missing, default or weak AUTH_KEY/SALT definitions
- Database credential exposure (masked), table-prefix and DB-host hardening checks
- Debug/exposure review: WP_DEBUG, DISALLOW_FILE_EDIT, FORCE_SSL_ADMIN, automatic updates
- File-permission posture and dangerous constants (FS_METHOD, WP_ALLOW_REPAIR) detection
- Secrets masked, CWE+ATT&CK mapping and TXT/MD/JSON/CSV/SARIF export with --fail-on gating

---

## ⚙️ Requirements

- **Linux**
- **No Python installation needed** — runs as a standalone executable

---

## 🚀 Usage

```bash
./OWpConfX /var/www/html
./OWpConfX --config /etc/wordpress/wp-config.php
./OWpConfX --discover /var/www
./OWpConfX /var/www/html --sarif -o owpconfx.sarif --min-severity medium --fail-on high
./OWpConfX --list-rules --format md
./OWpConfX --explain WPC-010
./OWpConfX --template wp-config > wp-config.php
./OWpConfX --salts
./OWpConfX --demo
./OWpConfX --help
```

---

## 📦 Part of OwlSec Toolkit

This tool is part of the **OwlSec** suite — a collection of 275+ security and privacy tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Owlsec LLC. All rights reserved — source will be published by 1 January 2027.

*Tools are distributed as pre-built executables until their source is published, by 1 January 2027 at the latest.*

---

## 🔍 Verification & Transparency

This tool is a pre-built executable until its source is published. These files let you see exactly what is inside it,
without the source:

- [`SBOM.cdx.json`](SBOM.cdx.json) — CycloneDX inventory: SHA-256 of this
  binary, bundled CPython version, and every bundled library with its exact
  version and license. Feed it to Grype, Trivy or Dependency-Track to audit
  our dependencies for CVEs yourself.
- [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) — the full license text
  of every third-party component, extracted from this binary.

**No telemetry, no analytics, no licence check-in.** This tool does not phone
home. Verify that claim yourself:

```bash
sudo strace -f -e trace=network ./OWpConfX --help   # watch every network call
firejail --net=none ./OWpConfX --help               # deny the network entirely
```

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)
