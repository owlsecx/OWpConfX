from __future__ import annotations

import os
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .audit import audit_targets
from .config_store import CONFIG
from .helpers import _KEY_NAMES, mask_secret
from .install import discover
from .render import render_result
from .salts_templates import _TPL_HTACCESS, _TPL_MU, _TPL_UPLOADS, generate_salts
from .ui import err, info, ok, print_header
from .wpconfig import parse_wp_config

_DEMO_WEAK_CONFIG = """<?php
/**
 * OWpConfX demo — deliberately insecure wp-config.php
 * // define( 'DISALLOW_FILE_EDIT', true );   <- inside a comment, must be ignored
 */
define( 'DB_NAME', 'wordpress' );
define( 'DB_USER', 'root' );
define( 'DB_PASSWORD', 'password' );
define( 'DB_HOST', 'db.example.net:3306' );
define( 'DB_CHARSET', 'utf8' );
define( 'DB_COLLATE', '' );

define( 'AUTH_KEY',         'put your unique phrase here' );
define( 'SECURE_AUTH_KEY',  'put your unique phrase here' );
define( 'LOGGED_IN_KEY',    'abc123' );
define( 'NONCE_KEY',        'Zq8#Lx2!pR7@vN4$kT9^mW3&hJ6*cF1(bD5)gS0-yA' );
define( 'AUTH_SALT',        'Zq8#Lx2!pR7@vN4$kT9^mW3&hJ6*cF1(bD5)gS0-yA' );
define( 'SECURE_AUTH_SALT', "dq.(z|G+v@K;4ePw<3s{W!r8X_y9N&uJ2^mT7%cB1" );
define( 'LOGGED_IN_SALT',   'Qm4*Rv9!Lp2@Wx7#Tz5$Ks8^Hn3&Jd6(Fb1)Gc0-Ya' );
# NONCE_SALT intentionally missing

$table_prefix = 'wp_';

define( 'WP_DEBUG', true );
define( 'WP_DEBUG_LOG', true );
define( 'SCRIPT_DEBUG', true );
define( 'SAVEQUERIES', true );
@ini_set( 'display_errors', 1 );
define( 'WP_ENVIRONMENT_TYPE', 'development' );
define( 'FORCE_SSL_ADMIN', false );
define( 'WP_ALLOW_REPAIR', true );
define( 'ALLOW_UNFILTERED_UPLOADS', true );
define( 'AUTOMATIC_UPDATER_DISABLED', true );
define( 'WP_AUTO_UPDATE_CORE', false );
define( 'CONCATENATE_SCRIPTS', true );
define( 'RELOCATE', true );
define( 'FS_METHOD', 'direct' );
define( 'FS_CHMOD_DIR', 0777 );
define( 'FTP_PASS', 'ftp-s3cret' );
define( 'COOKIE_DOMAIN', '.example.com' );
define( 'WP_HOME', 'http://www.example.com' );
define( 'EMPTY_TRASH_DAYS', 0 );
define( 'WP_HTTP_BLOCK_EXTERNAL', true );
define( 'WP_ACCESSIBLE_HOSTS', 'api.wordpress.org,*' );
define( 'WP_DEBUG', false );   // duplicate — PHP keeps the first one

if ( ! defined( 'ABSPATH' ) ) {
	define( 'ABSPATH', __DIR__ . '/' );
}
require_once ABSPATH . 'wp-settings.php';
define( 'DISALLOW_FILE_EDIT', true );   // too late — after wp-settings.php
"""

# Plain text only. The scanner matches this incomplete token without PHP code.
_DEMO_UPLOAD = "Scanner test marker: create_function(\n"
_DEMO_MU = "Plugin Name: Demo marker\nScanner test marker: create_function(\n"
_DEMO_HTACCESS_WEAK = "Options +Indexes\n# BEGIN WordPress\nRewriteEngine On\n# END WordPress\n"

_DEMO_EXPECT_WEAK: List[Tuple[str, str]] = [
    ("WPC-001", "WP_DEBUG"), ("WPC-002", "WP_DEBUG_DISPLAY"), ("WPC-003", "WP_DEBUG_LOG"),
    ("WPC-005", "SCRIPT_DEBUG"), ("WPC-006", "SAVEQUERIES"), ("WPC-007", "display_errors"),
    ("WPC-008", "development"), ("WPC-010", "DISALLOW_FILE_EDIT"), ("WPC-012", "ALLOW_UNFILTERED_UPLOADS"),
    ("WPC-013", "WP_ALLOW_REPAIR"), ("WPC-014", "FORCE_SSL_ADMIN"), ("WPC-016", "CONCATENATE_SCRIPTS"),
    ("WPC-017", "RELOCATE"), ("WPC-018", "WP_HTTP_BLOCK_EXTERNAL"), ("WPC-019", "*"),
    ("WPC-030", "NONCE_SALT"), ("WPC-031", "AUTH_KEY"), ("WPC-032", "LOGGED_IN_KEY"), ("WPC-033", "share"),
    ("WPC-040", "DB_PASSWORD"), ("WPC-042", "common"), ("WPC-043", "root"), ("WPC-044", "db.example.net"),
    ("WPC-046", "wp_"), ("WPC-048", "utf8"), ("WPC-050", "FTP_PASS"), ("WPC-055", "AUTOMATIC"),
    ("WPC-056", "WP_AUTO_UPDATE_CORE"), ("WPC-057", "5.8.1"), ("WPC-058", "5.8"), ("WPC-060", ".example.com"),
    ("WPC-061", "http://"), ("WPC-070", "readme"), ("WPC-071", "license"), ("WPC-072", "install"),
    ("WPC-074", "xmlrpc"), ("WPC-075", "phpinfo.php"), ("WPC-076", ".git"), ("WPC-077", "sample"),
    ("WPC-078", "wp-config"), ("WPC-080", "error_log"), ("WPC-086", "Indexes"), ("WPC-087", "wp-json"),
    ("WPC-090", "shell.php"), ("WPC-091", "uploads"), ("WPC-092", "uploads"), ("WPC-093", "debug.log"),
    ("WPC-094", "0644"), ("WPC-095", "create_function"), ("WPC-096", "mu-plugins"), ("WPC-097", "object-cache"),
    ("WPC-100", "wp-config.php.bak"), ("WPC-100", "wp-config.php~"), ("WPC-100", ".wp-config.php.swp"),
    ("WPC-101", ".sql"), ("WPC-102", ".zip"), ("WPC-103", "updraft"),
    ("WPC-110", "wp-file-manager"), ("WPC-111", "twentytwenty"),
    ("WPC-113", "twenty"), ("WPC-120", "0644"), ("WPC-123", "uploads"),
    ("WPC-124", "php"), ("WPC-125", "direct"), ("WPC-127", "FS_CHMOD_DIR"), ("WPC-128", ".htaccess"),
    ("WPC-141", "DISALLOW_FILE_EDIT"), ("WPC-142", "WP_DEBUG"),
]
_DEMO_EXPECT_PASS: List[str] = ["WPC-009", "WPC-022", "WPC-023", "WPC-034", "WPC-051", "WPC-059",
                                "WPC-079", "WPC-088", "WPC-098", "WPC-129"]
_DEMO_EXPECT_CFG: List[Tuple[str, str]] = [
    ("WPC-041", "DB_PASSWORD"), ("WPC-045", "DONT_VERIFY"), ("WPC-049", "sample"),
     ("WPC-011", "DISALLOW_FILE_MODS"), ("WPC-035", "getenv"), ("WPC-146", "secrets"),
     ("WPC-047", "wp-"), ("WPC-004", "debug"), ("WPC-015", "DISALLOW_UNFILTERED_HTML"),
]

_DEMO_CFG_ONLY = """<?php
define( 'DB_NAME', 'database_name_here' );
define( 'DB_USER', 'username_here' );
define( 'DB_PASSWORD', '' );
define( 'DB_HOST', '10.0.0.5' );
define( 'MYSQL_CLIENT_FLAGS', MYSQLI_CLIENT_SSL | MYSQLI_CLIENT_SSL_DONT_VERIFY_SERVER_CERT );
$table_prefix = 'wp-';
define( 'WP_ALLOW_MULTISITE', true );
define( 'ALTERNATE_WP_CRON', true );
define( 'DISALLOW_FILE_MODS', true );
define( 'ADMIN_COOKIE_PATH', '/' );
define( 'WP_DEBUG', true );
define( 'WP_DEBUG_DISPLAY', false );
define( 'WP_DEBUG_LOG', 'wp-content/debug.log' );
define( 'WP_DEBUG_LOG_ALT', 'x' );
$k = <<<EOT
heredoc with 'quotes' and define('FAKE', 1);
EOT;
""" + "\n".join("define( '" + k + "', getenv( 'WP_" + k + "' ) );" for k in _KEY_NAMES) + """
require_once __DIR__ . '/secrets.php';
"""

def _demo_write(p: Path, text: str, mode: int = 0o644) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p

def _demo_build_weak(root: Path) -> None:
    w = root / "weak"
    _demo_write(w / "wp-config.php", _DEMO_WEAK_CONFIG, 0o644)
    _demo_write(w / "wp-settings.php", "<?php // core\n")
    _demo_write(w / "wp-load.php", "<?php // core\n")
    _demo_write(w / "xmlrpc.php", "<?php // core\n")
    _demo_write(w / "readme.html", "<html><body>WordPress Version 5.8.1</body></html>\n")
    _demo_write(w / "license.txt", "GPLv2\n")
    _demo_write(w / "wp-config-sample.php", "<?php // sample\n")
    _demo_write(w / "phpinfo.php", "Demo placeholder\n")
    _demo_write(w / "error_log", "[01-Jan-2026] PHP Warning: /var/www/html/wp-includes/x.php\n")
    _demo_write(w / ".htaccess", _DEMO_HTACCESS_WEAK, 0o666)
    _demo_write(w / "wp-config.php.bak", _DEMO_WEAK_CONFIG, 0o644)
    _demo_write(w / "wp-config.php~", _DEMO_WEAK_CONFIG, 0o644)
    _demo_write(w / ".wp-config.php.swp", "b0VIM 8.2\n", 0o644)
    _demo_write(w / "site-backup.zip", "PK\x03\x04demo\n")
    _demo_write(w / ".git" / "HEAD", "ref: refs/heads/main\n")
    _demo_write(w / "wp-admin" / "install.php", "<?php // installer\n")
    _demo_write(w / "wp-admin" / "setup-config.php", "<?php // installer\n")
    _demo_write(w / "wp-includes" / "version.php", "<?php\n$wp_version = '5.8.1';\n$wp_db_version = 49752;\n")
    c = w / "wp-content"
    _demo_write(c / "debug.log", "PHP Notice: Undefined index in /var/www/html/wp-content/plugins/x.php\n", 0o644)
    _demo_write(c / "object-cache.php", "<?php // drop-in\n")
    _demo_write(c / "db-backup-2026.sql", "-- MySQL dump\nINSERT INTO wp_users VALUES (1,'admin','$P$B...');\n")
    _demo_write(c / "uploads" / "2026" / "01" / "shell.php", _DEMO_UPLOAD, 0o666)
    _demo_write(c / "uploads" / "2026" / "01" / "photo.jpg", "JFIF")
    os.chmod(c / "uploads", 0o777)
    _demo_write(c / "updraft" / "backup_2026-01-01-db.gz", "gz")
    _demo_write(c / "mu-plugins" / "cache-helper.php", _DEMO_MU)
    _demo_write(c / "plugins" / "wp-file-manager" / "readme.txt",
                "=== File Manager ===\nStable tag: 6.0\nTested up to: 5.5\n")
    _demo_write(c / "plugins" / "wp-file-manager" / "wp-file-manager.php",
                "<?php\n/*\nPlugin Name: WP File Manager\nVersion: 6.0\n*/\n")
    _demo_write(c / "plugins" / "old-gallery" / "readme.txt", "=== Old Gallery ===\nStable tag: trunk\n")
    for t in ("twentytwenty", "twentytwentyone", "twentytwentytwo", "twentytwentythree"):
        _demo_write(c / "themes" / t / "style.css", "/*\nTheme Name: " + t.title() + "\nVersion: 1.0\n*/\n")
    _demo_write(c / "themes" / "twentytwenty" / "functions.php.bak", "<?php // old\n")

def _demo_build_hardened(root: Path) -> None:
    base = root / "hardened"
    w = base / "public_html"
    salts = generate_salts()
    cfg = ("<?php\n" +
           "define( 'DB_NAME', getenv( 'WORDPRESS_DB_NAME' ) );\n"
           "define( 'DB_USER', getenv( 'WORDPRESS_DB_USER' ) );\n"
           "define( 'DB_PASSWORD', getenv( 'WORDPRESS_DB_PASSWORD' ) );\n"
           "define( 'DB_HOST', 'localhost' );\n"
           "define( 'DB_CHARSET', 'utf8mb4' );\n" + salts + "\n"
           "$table_prefix = 'wpx7q_';\n"
           "define( 'WP_DEBUG', false );\n"
           "define( 'DISALLOW_FILE_EDIT', true );\n"
           "define( 'DISALLOW_UNFILTERED_HTML', true );\n"
           "define( 'FORCE_SSL_ADMIN', true );\n"
           "define( 'CONCATENATE_SCRIPTS', false );\n"
           "define( 'WP_AUTO_UPDATE_CORE', 'minor' );\n"
           "define( 'WP_HOME', 'https://www.example.com' );\n"
           "if ( ! defined( 'ABSPATH' ) ) {\n\tdefine( 'ABSPATH', __DIR__ . '/public_html/' );\n}\n"
           "require_once ABSPATH . 'wp-settings.php';\n")
    _demo_write(base / "wp-config.php", cfg, 0o440)
    _demo_write(w / "wp-settings.php", "<?php // core\n")
    _demo_write(w / "wp-load.php", "<?php // core\n")
    _demo_write(w / "xmlrpc.php", "<?php // core\n")
    _demo_write(w / ".htaccess", _TPL_HTACCESS, 0o644)
    _demo_write(w / "wp-admin" / "index.php", "<?php // admin\n")
    _demo_write(w / "wp-includes" / "version.php", "<?php\n$wp_version = '6.8.1';\n")
    c = w / "wp-content"
    _demo_write(c / "index.php", "<?php // Silence is golden.\n")
    _demo_write(c / "uploads" / "index.php", "<?php // Silence is golden.\n")
    _demo_write(c / "uploads" / ".htaccess", _TPL_UPLOADS)
    _demo_write(c / "uploads" / "2026" / "logo.png", "PNG")
    _demo_write(c / "mu-plugins" / "owpconfx-hardening.php", _TPL_MU)
    _demo_write(c / "themes" / "twentytwentyfive" / "style.css", "/*\nTheme Name: Twenty Twenty-Five\nVersion: 1.2\n*/\n")
    _demo_write(c / "plugins" / "akismet" / "readme.txt", "=== Akismet ===\nStable tag: 5.4\n")
    for dp, _dn, _fn in os.walk(w):
        os.chmod(dp, 0o755)

def _demo_check(rep: Dict[str, Any], expect: List[Tuple[str, str]], missed: List[str]) -> int:
    hits = 0
    for rid, needle in expect:
        found = any(f["rule"] == rid and (needle.lower() in (f["evidence"] + " " + f["file"] + " " +
                                                             f["title"]).lower()) for f in rep["findings"])
        if found:
            hits += 1
        else:
            missed.append(rep["target"] + ": " + rid + " (" + needle + ")")
    return hits

def run_demo(verbose: bool = True) -> int:
    missed: List[str] = []
    tmp = Path(tempfile.mkdtemp(prefix="owpconfx-demo-"))
    old = dict(CONFIG)
    try:
        CONFIG.update({"check_perms": True, "scan_uploads": True, "inventory": True, "show_secrets": False,
                       "min_db_pass_len": 12, "min_key_len": 32})
        _demo_build_weak(tmp)
        _demo_build_hardened(tmp)
        cfgp = _demo_write(tmp / "cfgonly" / "wp-config.php", _DEMO_CFG_ONLY, 0o600)
        found = discover(tmp)
        roots = [p for p in found]
        result = audit_targets(roots, [cfgp])
        reps = {Path(r["path"]).name if r["kind"] == "wordpress" else "cfgonly": r for r in result["reports"]}
        total = 0
        hits = 0
        weak = reps.get("weak")
        hard = reps.get("public_html")
        cfo = reps.get("cfgonly")
        if weak is None or hard is None or cfo is None:
            missed.append("discovery: expected weak + hardened installs, got " + ", ".join(reps))
        if weak is not None:
            total += len(_DEMO_EXPECT_WEAK)
            hits += _demo_check(weak, _DEMO_EXPECT_WEAK, missed)
            if weak["score"]["grade"] not in ("E", "F"):
                missed.append("weak: grade " + weak["score"]["grade"] + " (expected E/F)")
            if any(("= password" in f["evidence"] or "ftp-s3cret" in f["evidence"]) for f in weak["findings"]):
                missed.append("weak: DB password not masked in evidence")
        if hard is not None:
            total += len(_DEMO_EXPECT_PASS)
            for rid in _DEMO_EXPECT_PASS:
                if any(f["rule"] == rid for f in hard["findings"]):
                    hits += 1
                else:
                    missed.append("hardened: missing pass " + rid)
            bad = [f["rule"] + " " + f["title"] for f in hard["findings"]
                   if f["severity"] in ("critical", "high", "medium")]
            total += 1
            if bad:
                missed.append("hardened: unexpected findings " + "; ".join(bad))
            else:
                hits += 1
            if hard["score"]["grade"] not in ("A+", "A"):
                missed.append("hardened: grade " + hard["score"]["grade"] + " (expected A/A+)")
        if cfo is not None:
            total += len(_DEMO_EXPECT_CFG)
            hits += _demo_check(cfo, _DEMO_EXPECT_CFG, missed)
            if any(f["evidence"].find("FAKE") >= 0 for f in cfo["findings"]):
                missed.append("cfgonly: heredoc content parsed as code")
        # tokenizer sanity
        total += 3
        c = parse_wp_config("<?php /* define('A', 1); */ // define('B',2);\n# define('C',3);\n"
                            "define('D', 'x' . \"y\\n\" . 'z'); define(\"E\", -5); define('F', true);\n")
        if set(c.defines) == {"D", "E", "F"}:
            hits += 1
        else:
            missed.append("tokenizer: comment handling " + ",".join(sorted(c.defines)))
        if c.get("D") == "xy\nz" and c.get("E") == -5:
            hits += 1
        else:
            missed.append("tokenizer: expression folding " + repr(c.get("D")) + " " + repr(c.get("E")))
        if mask_secret("SuperSecretPassw0rd!") != "SuperSecretPassw0rd!":
            hits += 1
        else:
            missed.append("masking: secrets shown in clear")
        if verbose:
            render_result(result, verbose=False)
            print_header("Self-test")
            info("Demo tree: " + str(tmp))
            info("Checks passed: " + str(hits) + "/" + str(total))
        if missed:
            for m in missed:
                if verbose:
                    err("MISSED " + m)
                else:
                    print("MISSED " + m, file=sys.stderr)
            if verbose:
                err("Self-test FAILED (" + str(len(missed)) + " miss(es))")
            return 3
        if verbose:
            ok("Self-test passed — all expected detections fired, hardened install is clean.")
        else:
            print("OWpConfX self-test passed: " + str(hits) + "/" + str(total))
        return 0
    finally:
        CONFIG.clear(); CONFIG.update(old)
        shutil.rmtree(tmp, ignore_errors=True)
