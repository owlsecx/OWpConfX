# OWpConfX — WordPress Installation Configuration Auditor
# Offline, read-only WordPress hardening auditor. Includes a small PHP tokenizer
# and expression evaluator to parse wp-config.php safely (no PHP executed), then
# audits keys & salts, debug flags, database config, auto-updates, cookies, file
# system and meta, plus webroot hygiene (xmlrpc, REST, .htaccess, mu-plugins,
# leftover backups/SQL/VCS), wp-content, plugin/theme inventory and permissions.
# Severity-scored into a grade, with hardened-config templates, salt generation
# and TXT / Markdown / JSON / CSV / SARIF export.

__version__ = "1.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
