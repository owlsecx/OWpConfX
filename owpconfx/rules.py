from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .severity import _SEV_PENALTY

def _rule(rid: str, cat: str, sev: str, title: str, cwe: str, mitre: str,
          desc: str, fix: str) -> Tuple[str, Dict[str, str]]:
    return rid, {"id": rid, "category": cat, "severity": sev, "title": title,
                 "cwe": cwe, "mitre": mitre, "description": desc, "remediation": fix}

RULES: Dict[str, Dict[str, str]] = dict([
    # ── debug ───────────────────────────────────────────────────────
    _rule('WPC-001', 'debug', 'medium', 'WP_DEBUG is enabled', 'CWE-489', 'T1592', 'WP_DEBUG = true switches PHP error reporting to E_ALL and turns on WordPress '
          'deprecation notices. On a production site this leaks absolute paths, plugin internals and SQL fragments to anyone who can trigger an error, and is a strong '
          'reconnaissance signal for attackers.', "define( 'WP_DEBUG', false ); in production. Use WP_ENVIRONMENT_TYPE = 'development' on dev hosts only."),
    _rule('WPC-002', 'debug', 'high', 'WP_DEBUG_DISPLAY prints errors into pages', 'CWE-209', 'T1592', 'When WP_DEBUG is true and WP_DEBUG_DISPLAY is true (or not '
          'defined — the default is true) PHP notices, warnings and fatal errors are rendered into HTML and REST/AJAX responses, disclosing paths, queries and '
          'sometimes secrets.', "define( 'WP_DEBUG_DISPLAY', false ); and @ini_set( 'display_errors', 0 ); — or disable WP_DEBUG."),
    _rule('WPC-003', 'debug', 'high', 'WP_DEBUG_LOG writes to the public wp-content/debug.log', 'CWE-532', 'T1005', 'WP_DEBUG_LOG = true logs to wp-content/debug.log, '
          'which is directly downloadable over HTTP on most servers. Debug logs routinely contain paths, SQL, user e-mails, tokens and stack traces and are harvested '
          'by automated scanners.', "Point the log outside the webroot: define( 'WP_DEBUG_LOG', '/var/log/wordpress/debug.log' ); or set it to false and deny *.log in "
          'the web server.'),
    _rule('WPC-004', 'debug', 'high', 'WP_DEBUG_LOG custom path is inside the webroot', 'CWE-532', 'T1005', 'WP_DEBUG_LOG is set to a file path that resolves inside '
          'the document root, so the log can be fetched by URL.', 'Use an absolute path outside the webroot owned by the PHP user, mode 0640.'),
    _rule('WPC-005', 'debug', 'low', 'SCRIPT_DEBUG enabled', 'CWE-489', 'T1592', 'SCRIPT_DEBUG forces WordPress to serve unminified development JS/CSS, increasing '
          'page weight and exposing development builds; it indicates a debugging configuration left in production.', "define( 'SCRIPT_DEBUG', false ); or remove the "
          'line.'),
    _rule('WPC-006', 'debug', 'medium', 'SAVEQUERIES enabled', 'CWE-200', 'T1592', 'SAVEQUERIES stores every SQL query with its call stack in memory ($wpdb->queries). '
          'Debug toolbars and some plugins print this array, exposing schema, data and paths; it also hurts performance.', "Remove define( 'SAVEQUERIES', true ); "
          'outside of development.'),
    _rule('WPC-007', 'debug', 'medium', 'display_errors forced on from wp-config.php', 'CWE-209', 'T1592', "wp-config.php calls ini_set( 'display_errors', 1 ) (or "
          'error_reporting(E_ALL) with display on) which overrides the server configuration for the whole WordPress request lifecycle.', 'Use @ini_set( '
          "'display_errors', 0 ); or delete the call."),
    _rule('WPC-008', 'debug', 'low', 'WP_ENVIRONMENT_TYPE is development / local', 'CWE-1188', 'T1592', 'WP_ENVIRONMENT_TYPE tells core and plugins that this is a '
          'non-production site. Several plugins relax security (e.g. allow application passwords over HTTP, verbose errors) when the type is local/development.', 'Set '
          "define( 'WP_ENVIRONMENT_TYPE', 'production' ); on live sites."),
    _rule('WPC-009', 'debug', 'pass', 'Debugging disabled', '', '', 'WP_DEBUG is off (or logs privately with display disabled).', '—'),
    # ── admin ───────────────────────────────────────────────────────
    _rule('WPC-010', 'admin', 'medium', 'DISALLOW_FILE_EDIT not enabled — theme/plugin editor active', 'CWE-94', 'T1505.003', 'The built-in Theme / Plugin File Editor '
          'lets any administrator (or an attacker with a stolen admin session / CSRF chain) write arbitrary PHP to disk, turning an account compromise into remote '
          'code execution and a persistent web shell.', "Add define( 'DISALLOW_FILE_EDIT', true ); to wp-config.php."),
    _rule('WPC-011', 'admin', 'info', 'DISALLOW_FILE_MODS enabled — updates must be deployed externally', 'CWE-1104', '', 'DISALLOW_FILE_MODS blocks the editor and '
          'all plugin/theme/core installs and updates from the dashboard. This is a strong hardening control but means security updates rely on your deployment '
          'pipeline.', 'Keep it only if a CI/CD or WP-CLI process applies updates promptly; monitor update feeds.'),
    _rule('WPC-012', 'admin', 'high', 'ALLOW_UNFILTERED_UPLOADS enabled', 'CWE-434', 'T1505.003', 'ALLOW_UNFILTERED_UPLOADS lets users with unfiltered_upload '
          'capability upload any file type — including .php, .phtml, .svg with script and .html — into wp-content/uploads.', 'Remove define( '
          "'ALLOW_UNFILTERED_UPLOADS', true ); and whitelist MIME types with the upload_mimes filter."),
    _rule('WPC-013', 'admin', 'high', 'WP_ALLOW_REPAIR enabled — unauthenticated DB repair page', 'CWE-306', 'T1499.004', 'With WP_ALLOW_REPAIR = true the page '
          '/wp-admin/maint/repair.php is reachable WITHOUT authentication and lets anyone launch table repair/optimise operations, a denial-of-service and '
          'information-disclosure vector.', "Remove define( 'WP_ALLOW_REPAIR', true ); immediately after use."),
    _rule('WPC-014', 'admin', 'medium', 'FORCE_SSL_ADMIN disabled or missing', 'CWE-319', 'T1557', 'Without FORCE_SSL_ADMIN logins and admin sessions may travel over '
          'plain HTTP, exposing credentials and auth cookies to network attackers.', "define( 'FORCE_SSL_ADMIN', true ); and serve the whole site over HTTPS."),
    _rule('WPC-015', 'admin', 'low', 'DISALLOW_UNFILTERED_HTML not set', 'CWE-79', 'T1189', 'Administrators and Editors hold unfiltered_html and may publish raw '
          '<script>. A compromised editor account therefore yields stored XSS against every visitor and other admins.', "define( 'DISALLOW_UNFILTERED_HTML', true ); "
          'unless editors genuinely need raw HTML.'),
    _rule('WPC-016', 'admin', 'low', 'CONCATENATE_SCRIPTS not disabled (load-scripts.php DoS)', 'CWE-400', 'T1499.003', 'load-scripts.php / load-styles.php '
          'concatenate arbitrary lists of registered scripts for unauthenticated requests (CVE-2018-6389). Very long load[] lists cause heavy CPU/IO; disabling '
          'concatenation removes the amplification.', "define( 'CONCATENATE_SCRIPTS', false ); and/or block /wp-admin/load-*.php for anonymous users."),
    _rule('WPC-017', 'admin', 'medium', 'RELOCATE enabled', 'CWE-284', 'T1491', 'RELOCATE = true makes wp-login.php rewrite the siteurl option to whatever host the '
          'login request arrived on — intended for one-off migrations. Left on it allows host-header driven site URL changes.', "Remove define( 'RELOCATE', true ); "
          'after migration.'),
    _rule('WPC-018', 'admin', 'info', 'WP_HTTP_BLOCK_EXTERNAL configured', 'CWE-918', 'T1090', 'WP_HTTP_BLOCK_EXTERNAL restricts outbound HTTP made through the WP '
          'HTTP API (SSRF hardening). Updates and licence checks need WP_ACCESSIBLE_HOSTS allow-listing.', 'Keep it if desired and allow-list: define( '
          "'WP_ACCESSIBLE_HOSTS', 'api.wordpress.org,*.wordpress.org' );"),
    _rule('WPC-019', 'admin', 'low', 'WP_ACCESSIBLE_HOSTS allows every host', 'CWE-918', 'T1090', 'WP_HTTP_BLOCK_EXTERNAL is defeated by a bare "*" entry in '
          'WP_ACCESSIBLE_HOSTS.', 'List only the specific hosts that must be reachable.'),
    _rule('WPC-022', 'admin', 'pass', 'Theme/plugin file editor disabled', '', '', 'DISALLOW_FILE_EDIT (or DISALLOW_FILE_MODS) is true.', '—'),
    _rule('WPC-023', 'admin', 'pass', 'FORCE_SSL_ADMIN enabled', '', '', 'Admin traffic is forced over HTTPS.', '—'),
    # ── keys ────────────────────────────────────────────────────────
    _rule('WPC-030', 'keys', 'high', 'Authentication key / salt missing', 'CWE-330', 'T1550.004', 'One of the eight secret keys (AUTH_KEY, SECURE_AUTH_KEY, '
          'LOGGED_IN_KEY, NONCE_KEY and the matching *_SALT) is not defined. WordPress then derives it from the database (secret_key option) or uses a weaker '
          'fallback, making cookies and nonces easier to forge if the DB leaks.', 'Generate a fresh set at https://api.wordpress.org/secret-key/1.1/salt/ (or OWpConfX '
          'menu 7) and define all eight.'),
    _rule('WPC-031', 'keys', 'critical', "Key / salt is the sample placeholder 'put your unique phrase here'", 'CWE-1392', 'T1550.004', 'The value shipped in '
          'wp-config-sample.php is public. Anyone can compute valid authentication cookies and nonces (with a known user and password hash fragment) — effectively a '
          'hard-coded default credential.', 'Replace every key and salt with unique random 64-character values and force all users to log in again.'),
    _rule('WPC-032', 'keys', 'high', 'Key / salt is short or low-entropy', 'CWE-331', 'T1110', 'A secret key shorter than 32 characters or with very low character '
          'entropy can be brute-forced offline once a cookie or nonce is captured.', 'Use 64 random printable characters per key (wp config shuffle-salts).'),
    _rule('WPC-033', 'keys', 'medium', 'Duplicate key / salt values', 'CWE-330', 'T1550.004', 'Two or more of the eight keys share the same value, reducing the '
          'effective secret space and the separation between cookie schemes.', 'Every key and salt must be independently random.'),
    _rule('WPC-034', 'keys', 'pass', 'All keys and salts defined, unique and strong', '', '', 'Eight high-entropy unique secrets are configured.', '—'),
    _rule('WPC-035', 'keys', 'info', 'Keys / salts loaded dynamically', 'CWE-330', '', 'One or more secrets are loaded through getenv(), a constant or include and '
          'cannot be evaluated offline.', 'Ensure the external source supplies unique random 64-character values.'),
    # ── database ────────────────────────────────────────────────────
    _rule('WPC-040', 'database', 'medium', 'DB_PASSWORD stored inline in wp-config.php', 'CWE-260', 'T1552.001', 'The database password is a literal in wp-config.php. '
          'Any arbitrary-file-read, backup leak, or source-disclosure bug yields full database access (user hashes, sessions, content).', 'Load it from the '
          "environment ( define( 'DB_PASSWORD', getenv('WORDPRESS_DB_PASSWORD') ); ) or a file outside the webroot readable only by the PHP user; keep wp-config.php "
          'at 0400/0440.'),
    _rule('WPC-041', 'database', 'critical', 'DB_PASSWORD is empty', 'CWE-521', 'T1078.001', 'The database account has no password. Anyone reaching the MySQL/MariaDB '
          'port (or a local user) can log in as the WordPress DB user.', 'Set a strong unique password on the DB account and update wp-config.php.'),
    _rule('WPC-042', 'database', 'high', 'DB_PASSWORD is weak, default or equals the user name', 'CWE-521', 'T1110.001', 'The database password is short, a '
          'dictionary/default value (e.g. password_here, root, wordpress) or identical to DB_USER.', 'Use 20+ random characters; rotate with ALTER USER and update '
          'wp-config.php.'),
    _rule('WPC-043', 'database', 'high', 'DB_USER is root / an administrative account', 'CWE-250', 'T1078.003', 'WordPress connects as root (or admin/sa). A single '
          'SQL injection in any plugin then grants FILE, SUPER and access to every database on the server.', 'Create a dedicated user with privileges only on the '
          'WordPress schema (SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX, DROP).'),
    _rule('WPC-044', 'database', 'medium', 'Remote DB_HOST without TLS (MYSQL_CLIENT_FLAGS)', 'CWE-319', 'T1040', 'DB_HOST points to a non-local server but '
          'MYSQL_CLIENT_FLAGS does not include MYSQLI_CLIENT_SSL, so credentials and all queries cross the network in clear text.', "define( 'MYSQL_CLIENT_FLAGS', "
          'MYSQLI_CLIENT_SSL ); and require SSL for the DB user (REQUIRE SSL).'),
    _rule('WPC-045', 'database', 'medium', 'DB TLS certificate verification disabled', 'CWE-295', 'T1557', 'MYSQL_CLIENT_FLAGS contains '
          'MYSQLI_CLIENT_SSL_DONT_VERIFY_SERVER_CERT — the connection is encrypted but open to man-in-the-middle.', 'Remove the DONT_VERIFY flag and install the DB CA '
          'certificate.'),
    _rule('WPC-046', 'database', 'low', "Default table prefix 'wp_'", 'CWE-1188', 'T1190', "$table_prefix = 'wp_' is the default. It is not a security boundary, but "
          'many automated SQL injection payloads hard-code wp_users / wp_options and fail against a custom prefix.', "Use a random prefix (e.g. 'wp7k2q_') on new "
          'installs; changing an existing one needs a migration.'),
    _rule('WPC-047', 'database', 'medium', 'Invalid $table_prefix', 'CWE-20', '', '$table_prefix may only contain letters, digits and underscores; otherwise WordPress '
          'refuses to load.', 'Fix $table_prefix to match [A-Za-z0-9_]+.'),
    _rule('WPC-048', 'database', 'low', 'Legacy DB_CHARSET (not utf8mb4)', 'CWE-176', 'T1190', "DB_CHARSET 'utf8' (3-byte) or latin1 is legacy. 4-byte characters are "
          'truncated, which historically enabled stored-XSS via comment truncation (CVE-2015-3440 family).', "define( 'DB_CHARSET', 'utf8mb4' ); and convert tables."),
    _rule('WPC-049', 'database', 'high', 'Sample placeholder database settings left in wp-config.php', 'CWE-1188', 'T1078.001', 'DB_NAME / DB_USER / DB_PASSWORD still '
          'hold wp-config-sample.php values (database_name_here, username_here, password_here) — either the site is not installed (installer reachable) or it uses '
          'guessable credentials.', 'Complete installation with real credentials or remove the install.'),
    _rule('WPC-050', 'database', 'medium', 'FTP / SSH credentials stored inline (FTP_PASS / FTP_PRIKEY)', 'CWE-260', 'T1552.001', 'FTP_PASS, FTP_USER with FTP_HOST, '
          'or FTP_PRIKEY paths give anyone reading wp-config.php shell/FTP access to the server.', 'Use FS_METHOD with proper ownership instead of stored FTP '
          'credentials, or load them from the environment.'),
    _rule('WPC-051', 'database', 'pass', 'Database credentials externalised', '', '', 'DB_PASSWORD is not a literal in wp-config.php.', '—'),
    # ── updates ─────────────────────────────────────────────────────
    _rule('WPC-055', 'updates', 'medium', 'AUTOMATIC_UPDATER_DISABLED — all automatic updates off', 'CWE-1104', 'T1190', 'All background updates (core security '
          'releases, translations, plugin/theme auto-updates) are disabled. Unpatched WordPress is the most common root cause of compromise.', 'Remove the constant or '
          'ensure an external patch process updates within 24h of a security release.'),
    _rule('WPC-056', 'updates', 'medium', 'WP_AUTO_UPDATE_CORE = false — core security releases not auto-applied', 'CWE-1104', 'T1190', 'Even minor (security) core '
          'releases will not be installed automatically.', "Use define( 'WP_AUTO_UPDATE_CORE', 'minor' ); (default) or true."),
    _rule('WPC-057', 'updates', 'info', 'WordPress core version detected', '', '', 'Version string read from wp-includes/version.php.', '—'),
    _rule('WPC-058', 'updates', 'info', 'WordPress core branch is outdated / out of security support', 'CWE-1104', 'T1190', 'The installed core branch is older than '
          'the branches currently receiving security backports, or very old. Known vulnerabilities in core may be unpatched.', 'Upgrade to the latest WordPress '
          'release (wp core update).'),
    _rule('WPC-059', 'updates', 'pass', 'Core automatic minor updates enabled', '', '', 'Security releases auto-apply.', '—'),
    # ── cookies ─────────────────────────────────────────────────────
    _rule('WPC-060', 'cookies', 'medium', 'COOKIE_DOMAIN is a wildcard / parent domain', 'CWE-565', 'T1539', 'COOKIE_DOMAIN with a leading dot or a parent domain '
          'sends WordPress auth cookies to every sub-domain. Any XSS or takeover on a sibling sub-domain can steal admin sessions.', 'Leave COOKIE_DOMAIN undefined or '
          "set it to the exact host (define( 'COOKIE_DOMAIN', 'www.example.com' );)."),
    _rule('WPC-061', 'cookies', 'low', 'WP_HOME / WP_SITEURL uses http://', 'CWE-319', 'T1557', 'The site URL is plain HTTP, so generated links, redirects and cookies '
          'are not bound to TLS.', 'Switch WP_HOME and WP_SITEURL to https://.'),
    # ── webroot ─────────────────────────────────────────────────────
    _rule('WPC-070', 'webroot', 'low', 'readme.html present in webroot', 'CWE-200', 'T1592.002', 'readme.html discloses the WordPress major version to unauthenticated '
          'visitors and scanners.', 'Delete readme.html after each update (or deny it in the web server).'),
    _rule('WPC-071', 'webroot', 'info', 'license.txt present in webroot', 'CWE-200', 'T1592.002', 'license.txt fingerprints WordPress (and its date) to scanners.',
          'Delete or deny license.txt.'),
    _rule('WPC-072', 'webroot', 'info', 'wp-admin/install.php present', 'CWE-200', 'T1592.002', 'The installer is part of core and harmless on an installed site, but '
          'it is fingerprinted and becomes critical if the database is ever emptied or unreachable.', 'Deny /wp-admin/install.php and /wp-admin/setup-config.php in '
          'the web server.'),
    _rule('WPC-073', 'webroot', 'critical', 'WordPress not configured — installer reachable', 'CWE-306', 'T1190', 'No wp-config.php was found but '
          'wp-admin/setup-config.php and install.php exist. Anyone browsing to the site can complete the installation, point it at their own database and gain code '
          'execution.', 'Complete installation immediately or remove the files from the webroot.'),
    _rule('WPC-074', 'webroot', 'medium', 'xmlrpc.php present and not blocked', 'CWE-307', 'T1110.001', 'xmlrpc.php allows system.multicall password brute force '
          '(hundreds of guesses per request), pingback SSRF/DDoS reflection and legacy authenticated APIs. No blocking rule was found in .htaccess or a mu-plugin.',
          "Add a <Files xmlrpc.php> Require all denied </Files> block (or the equivalent server rule) and/or add_filter( 'xmlrpc_enabled', '__return_false' ); in a "
          'mu-plugin.'),
    _rule('WPC-075', 'webroot', 'high', 'Diagnostic / leftover PHP file in webroot', 'CWE-489', 'T1592', 'Files like phpinfo.php, info.php, test.php, adminer.php or '
          'installer scripts expose environment details, database managers or code execution to anonymous users.', 'Delete leftover diagnostic and admin scripts from '
          'the webroot.'),
    _rule('WPC-076', 'webroot', 'high', 'Version-control metadata in webroot', 'CWE-527', 'T1213', 'A .git / .svn / .hg directory inside the webroot can be downloaded '
          'to reconstruct the source, history and frequently committed secrets.', 'Deploy without VCS metadata or deny access to dot-directories.'),
    _rule('WPC-077', 'webroot', 'low', 'wp-config-sample.php present', 'CWE-200', 'T1592.002', 'The sample file is harmless but confirms WordPress and its version '
          'era; often copied by mistake.', 'Delete wp-config-sample.php.'),
    _rule('WPC-078', 'webroot', 'low', 'wp-config.php inside webroot without .htaccess protection', 'CWE-538', 'T1005', 'wp-config.php lives in the document root and '
          'no deny rule exists for it. If PHP processing ever fails (misconfigured handler, editor swap file) the file is served as plain text.', 'Move wp-config.php '
          'one directory above the webroot (WordPress supports this) or add <Files wp-config.php> Require all denied </Files>.'),
    _rule('WPC-079', 'webroot', 'pass', 'wp-config.php located outside the webroot', '', '', 'wp-config.php lives one level above ABSPATH.', '—'),
    _rule('WPC-080', 'webroot', 'medium', 'PHP error_log files in webroot', 'CWE-532', 'T1005', 'error_log / php_errors.log files sitting in public directories are '
          'downloadable and disclose paths and data.', 'Delete them and configure error_log outside the webroot.'),
    # ── htaccess ────────────────────────────────────────────────────
    _rule('WPC-085', 'htaccess', 'info', 'No WordPress block in .htaccess', 'CWE-16', '', 'The root .htaccess is missing or lacks "# BEGIN WordPress". On Apache this '
          'suggests permalinks are not managed or the server is Nginx (rules then live elsewhere).', 'Ensure the server config contains the WordPress rewrite and '
          'protection rules.'),
    _rule('WPC-086', 'htaccess', 'medium', '.htaccess enables directory listing (Options +Indexes)', 'CWE-548', 'T1083', 'Options Indexes allows browsing directories '
          'without an index file.', 'Use Options -Indexes.'),
    _rule('WPC-087', 'htaccess', 'info', 'wp-json user enumeration not restricted', 'CWE-200', 'T1589.001', 'No rule or mu-plugin restricting /wp-json/wp/v2/users or '
          '?author=N was found. Anonymous visitors can list author slugs to seed password attacks.', 'Add a mu-plugin that unsets /wp/v2/users for anonymous users '
          "(template 'mu-rest') or a server rule."),
    _rule('WPC-088', 'htaccess', 'pass', 'xmlrpc.php blocked', '', '', 'A blocking rule for xmlrpc.php exists.', '—'),
    # ── content ─────────────────────────────────────────────────────
    _rule('WPC-090', 'content', 'high', 'PHP files inside wp-content/uploads', 'CWE-434', 'T1505.003', 'The uploads directory should only contain media. Executable '
          'PHP there is the classic indicator of a web shell planted via a vulnerable upload form, or of a plugin storing code in a writable public path.',
          'Investigate and remove the files, then deny PHP execution in uploads (template htaccess-uploads).'),
    _rule('WPC-091', 'content', 'low', 'Directory listing possible in uploads (no index.php, no -Indexes)', 'CWE-548', 'T1083', 'wp-content/uploads has no '
          'index.php/index.html and no .htaccess disabling Indexes; on servers with autoindex on, every uploaded file (including private attachments and backups) can '
          'be enumerated.', "Add an empty index.php ('<?php // Silence is golden.') or Options -Indexes."),
    _rule('WPC-092', 'content', 'medium', 'PHP execution not denied in uploads', 'CWE-434', 'T1505.003', 'No .htaccess in wp-content/uploads denies PHP execution. A '
          'single upload-filter bypass then becomes RCE.', 'Add <FilesMatch "\\.(php|phtml|phar|php\\d)$"> Require all denied </FilesMatch> to uploads/.htaccess.'),
    _rule('WPC-093', 'content', 'medium', 'debug.log present in wp-content', 'CWE-532', 'T1005', 'A WordPress debug log exists in the public wp-content directory.',
          'Delete it, disable WP_DEBUG_LOG or relocate the log outside the webroot.'),
    _rule('WPC-094', 'content', 'high', 'debug.log is world-readable', 'CWE-532', 'T1005', 'The debug log is readable by any local user and almost certainly by the '
          'web server for download.', 'chmod 0600 the log (owner = PHP user) and move it outside the webroot.'),
    _rule('WPC-095', 'content', 'high', 'Executable code in mu-plugins / drop-ins uses obfuscation primitives', 'CWE-506', 'T1505.003', 'A must-use plugin or drop-in '
          '(always loaded, cannot be disabled from the dashboard) contains eval / base64_decode / gzinflate / assert / str_rot13 chains typical of backdoors.',
          'Review the file manually against a known-good copy; remove if not legitimate.'),
    _rule('WPC-096', 'content', 'info', 'mu-plugins present', '', '', 'Must-use plugins run on every request and do not appear in the normal plugin list.', 'Review '
          'the mu-plugins inventory periodically.'),
    _rule('WPC-097', 'content', 'info', 'Drop-in files present', '', '', 'advanced-cache.php, object-cache.php, db.php, sunrise.php etc. replace core behaviour.',
          'Verify each drop-in belongs to an installed, maintained plugin.'),
    _rule('WPC-098', 'content', 'pass', 'Uploads directory clean', '', '', 'No PHP files in uploads and PHP execution denied.', '—'),
    # ── backups ─────────────────────────────────────────────────────
    _rule('WPC-100', 'backups', 'critical', 'Backup / editor copy of wp-config.php', 'CWE-530', 'T1552.001', 'wp-config.php.bak / .old / .orig / .save / ~ / .swp '
          'copies are NOT executed by PHP and are served as plain text — disclosing DB credentials and secret keys to anyone who requests them.', 'Delete the copy '
          'immediately, then rotate DB_PASSWORD and all keys/salts.'),
    _rule('WPC-101', 'backups', 'critical', 'SQL dump inside the webroot', 'CWE-530', 'T1005', 'A .sql / .sql.gz database dump sits in a web-accessible directory, '
          'exposing every user hash, e-mail and secret option.', 'Move dumps off the web server (or at least outside the webroot) and rotate exposed credentials.'),
    _rule('WPC-102', 'backups', 'high', 'Site archive inside the webroot', 'CWE-530', 'T1005', 'A .zip / .tar / .tar.gz / .tgz / .7z / .rar / .wpress archive in the '
          'webroot may contain the full site, including wp-config.php.', 'Store backups outside the webroot with restrictive permissions.'),
    _rule('WPC-103', 'backups', 'high', 'Backup plugin output directory web-accessible', 'CWE-552', 'T1005', 'A backup plugin directory (updraft, ai1wm-backups, '
          'backups-dup-lite, backwpup…) contains archives but no deny-all .htaccess / index protection.', 'Configure the plugin to store backups off-site or add '
          '"Require all denied" to the directory.'),
    # ── inventory ───────────────────────────────────────────────────
    _rule('WPC-110', 'inventory', 'info', 'Plugin inventory', '', '', 'Installed plugins with versions from readme.txt "Stable tag" or the main plugin header.',
          'Remove unused plugins; keep the rest updated.'),
    _rule('WPC-111', 'inventory', 'info', 'Theme inventory', '', '', 'Installed themes with versions from style.css / readme.txt.', 'Remove unused themes (keep one '
          'default).'),
    _rule('WPC-113', 'inventory', 'low', 'Many unused default themes installed', 'CWE-1104', 'T1190', 'Several bundled Twenty* themes are present. Inactive themes '
          'still ship reachable PHP and need updates.', 'Keep only the active theme and one fallback default theme.'),
    # ── perms ───────────────────────────────────────────────────────
    _rule('WPC-120', 'perms', 'medium', 'wp-config.php is world-readable', 'CWE-732', 'T1552.001', 'Any local account (other tenants, compromised services) can read '
          'DB credentials and keys. Recommended mode is 0400 or 0440 (0600/0640 when the PHP user must write it).', 'chmod 0440 wp-config.php ; chown '
          '<owner>:<php-group> wp-config.php'),
    _rule('WPC-121', 'perms', 'critical', 'wp-config.php is world-writable', 'CWE-732', 'T1505.003', 'Any local user can inject PHP into a file executed on every '
          'request.', 'chmod 0440 wp-config.php immediately and investigate for tampering.'),
    _rule('WPC-123', 'perms', 'high', 'World-writable directories in the WordPress tree', 'CWE-732', 'T1505.003', 'Directories with mode o+w allow any local user to '
          'drop PHP into web-served paths.', 'find <root> -type d -perm -0002 -exec chmod o-w {} + ; directories should be 0755 (0775 for uploads at most).'),
    _rule('WPC-124', 'perms', 'high', 'World-writable PHP files', 'CWE-732', 'T1505.003', 'PHP files that any local user can modify allow code injection.', 'find '
          '<root> -type f -name "*.php" -perm -0002 -exec chmod o-w {} + ; files should be 0644.'),
    _rule('WPC-125', 'perms', 'high', "FS_METHOD 'direct' combined with world-writable directories", 'CWE-732', 'T1505.003', "FS_METHOD = 'direct' makes WordPress "
          'write files as the PHP user; together with world-writable directories, code installed through the dashboard and by other local users is indistinguishable.',
          'Fix ownership so only the deploy user owns code; remove world-writable bits; prefer DISALLOW_FILE_MODS.'),
    _rule('WPC-126', 'perms', 'low', "FS_METHOD forced to 'direct'", 'CWE-276', 'T1505.003', "FS_METHOD = 'direct' bypasses WordPress's ownership sanity check and "
          'implies the PHP process can write the code base.', 'Prefer read-only code owned by a deploy user and DISALLOW_FILE_MODS.'),
    _rule('WPC-127', 'perms', 'high', 'FS_CHMOD_FILE / FS_CHMOD_DIR world-writable', 'CWE-732', 'T1505.003', 'WordPress will create files/directories with '
          'world-writable modes (e.g. 0666 / 0777).', "define( 'FS_CHMOD_DIR', ( 0755 & ~ umask() ) ); define( 'FS_CHMOD_FILE', ( 0644 & ~ umask() ) );"),
    _rule('WPC-128', 'perms', 'medium', '.htaccess is writable by others', 'CWE-732', 'T1505.003', 'A writable root .htaccess lets attackers add handlers (AddType '
          'application/x-httpd-php) or redirects.', 'chmod 0644 .htaccess (0444 if WordPress need not manage permalinks).'),
    _rule('WPC-129', 'perms', 'pass', 'wp-config.php permissions restrictive', '', '', 'wp-config.php is not readable or writable by other users.', '—'),
    # ── meta ────────────────────────────────────────────────────────
    _rule('WPC-140', 'meta', 'info', 'Installation summary', '', '', 'Parsed configuration overview.', '—'),
    _rule('WPC-141', 'meta', 'medium', 'define() placed after wp-settings.php is loaded', 'CWE-1188', '', 'Constants defined after require_once ABSPATH . '
          "'wp-settings.php' are ignored for most hardening flags (they are read during bootstrap), giving a false sense of security.", 'Move all define() calls above '
          "the /* That's all, stop editing! */ line."),
    _rule('WPC-142', 'meta', 'low', 'Constant defined more than once', 'CWE-1188', '', 'PHP keeps the FIRST definition and emits a warning for the second; the later '
          'value you see is not active.', 'Keep one definition per constant.'),
    _rule('WPC-143', 'meta', 'info', 'wp-config.php could not be fully parsed', 'CWE-20', '', 'The tokenizer hit unterminated strings/comments; some settings may be '
          'missed.', 'Check the file with php -l.'),
    _rule('WPC-144', 'meta', 'info', 'Internal check error', '', '', 'A check raised an exception and was skipped.', '—'),
    _rule('WPC-145', 'meta', 'info', 'File could not be read', '', '', 'Permission denied or I/O error.', 'Run with sufficient read privileges.'),
    _rule('WPC-146', 'meta', 'info', 'wp-config.php includes another file', 'CWE-829', '', 'Configuration is split into included files which OWpConfX does not follow '
          'for evaluation.', 'Audit the included files separately; keep them outside the webroot.'),
])

def finding(rule: str, file: str = "", line: int = 0, evidence: str = "",
            severity: Optional[str] = None, title: Optional[str] = None) -> Dict[str, Any]:
    m = RULES.get(rule, {})
    sev = severity or m.get("severity", "info")
    if sev not in _SEV_PENALTY:
        sev = "info"
    return {
        "rule": rule, "category": m.get("category", "meta"), "severity": sev,
        "title": title or m.get("title", rule), "file": file, "line": int(line or 0),
        "evidence": evidence, "cwe": m.get("cwe", ""), "mitre": m.get("mitre", ""),
        "fix": m.get("remediation", ""),
    }
