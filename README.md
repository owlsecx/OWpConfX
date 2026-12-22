<h1 align="center">🦉 OWpConfX</h1>

<p align="center"><b>WordPress Installation Configuration Auditor</b><br/>
wp-config.php · keys & salts · debug · database · updates · webroot hygiene · wp-content · backups · permissions</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OWeb-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OWeb"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **OFFLINE & READ-ONLY.** OWpConfX never executes PHP, never modifies the
> installation and makes no network calls. Audit only WordPress installs you own
> or are authorised to assess.

## 📌 Overview

OWpConfX is an offline auditor for **WordPress installation hardening**. At its
core is a small, purpose-built **PHP tokenizer and expression evaluator** that
reads `wp-config.php` the way PHP would — resolving `define()`s, concatenation
and constant expressions — **without ever executing PHP**, so it understands the
config instead of grepping it.

From there it audits the whole install: **keys & salts** (placeholder /
low-entropy / reused), **debug** flags (`WP_DEBUG`, display, log in webroot),
**database** settings (default/weak credentials, local vs remote host, SSL),
**auto-updates**, **cookies**, **filesystem** constants (`DISALLOW_FILE_EDIT`,
`FS_METHOD`) and **version** support status. It then walks the **webroot** for
hygiene problems — exposed `xmlrpc.php`, open REST user enumeration, weak or
missing `.htaccess`, suspicious mu-plugins, and leftover `wp-config.php.bak`,
`.sql`, archive and VCS artifacts — inspects **wp-content** and the **uploads**
directory, inventories **plugins and themes**, and checks **permissions**
(world-writable dirs, config mode).

Every finding is severity-scored into a **grade**, and the report exports to
**TXT**, **Markdown**, **JSON**, **CSV** and **SARIF**. It also ships
**hardened-config templates** (wp-config, .htaccess, uploads, mu-plugin, perms)
and a cryptographically-strong **salt generator**.

## 💭 Why I built this

WordPress hardening guides are long and most of the "scanners" either need a
running site or just pattern-match the config text and miss anything that spans
a concatenation or a constant. I wanted a tool that actually *parses*
`wp-config.php` — safely, with no PHP runtime — tells me exactly which salts are
placeholders, whether debug is leaking to the webroot, and what junk got left in
the docroot, and then hands me the corrected config and `.htaccess` to drop in.
Offline and read-only, so it's safe to run against a live docroot.

## ✨ Features

- **Safe PHP parsing** — built-in tokenizer + expression evaluator, no PHP executed
- **Config audit** — keys/salts, debug, database, updates, cookies, filesystem, meta
- **Webroot hygiene** — xmlrpc, REST user enum, .htaccess, mu-plugins, leftover backups/SQL/VCS
- **wp-content** — uploads exposure, suspicious PHP, plugin & theme inventory
- **Permissions** — world-writable directories, config file mode
- **Scoring** — severity-weighted grade and posture
- **Templates** — hardened wp-config / .htaccess / uploads / mu-plugin / perms
- **Salts** — strong salt/key generator
- **Exports** — TXT, Markdown, JSON, CSV, SARIF
- Interactive menu, full CLI, and a built-in demo

## 📥 Install

```bash
git clone https://github.com/owlsecx/OWpConfX.git
cd OWpConfX
pip install .           # installs the `OWpConfX` command
# or: python3 -m owpconfx
```

Pure standard library — no third-party dependencies.

## 🚀 Usage

```bash
OWpConfX                                  # interactive menu
OWpConfX /var/www/html                     # audit a WordPress root
OWpConfX -c /var/www/html/wp-config.php     # config-only audit
OWpConfX /var/www/html -f sarif -o wp.sarif
OWpConfX /var/www/html --fail-on high       # CI gate
OWpConfX --salts                            # generate fresh salts
OWpConfX --template wp-config               # print a hardened template
OWpConfX --demo                             # run against a generated sample
OWpConfX --version
```

## 🗂️ Project layout

A Python package (`owpconfx/`): `identity`, `colours`, `ui`, `config_store`,
`severity`, `rules`, `php_parser`, `wpconfig`, `helpers`, `install`,
`checks_config`, `checks_webroot`, `checks_inventory`, `scoring`, `audit`,
`render`, `report`, `output`, `salts_templates`, `demo`, `interactive`, `menu`,
`cli` and `entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OWpConfX/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
