<?php
/**
 * includes/bootstrap.php
 *
 * Session-less core initialisation shared by the web UI (via config.php) and
 * the JSON API (api/v1/index.php):
 *   - constants and paths
 *   - optional local configuration (private_data/config.local.php)
 *   - error handling
 *   - SQLite connection and schema migrations
 *   - shared helper libraries
 *
 * This file MUST NOT start a session or send headers.
 */

if (defined('SUBSIG_BOOTSTRAPPED')) {
    return;
}
define('SUBSIG_BOOTSTRAPPED', true);

// ---------------------------------------------------------------------
// 1. CONSTANTS & PATHS
// ---------------------------------------------------------------------
define('APP_VERSION', '2.1.1');
define('APP_RELEASE_DATE', '2026-12');  // shown on the About page; update with every release
define('APP_ROOT', dirname(__DIR__));                      // public_html/
define('TEMPLATES_DIR', APP_ROOT . '/templates');
define('IMAGES_DIR', APP_ROOT . '/img');

// The data directory lives OUTSIDE the web root. It can be relocated with the
// SUBSIG_DATA_DIR environment variable (e.g. for Docker setups).
$envDataDir = getenv('SUBSIG_DATA_DIR');
define('BASE_DIR', ($envDataDir !== false && $envDataDir !== '') ? rtrim($envDataDir, '/\\') : (APP_ROOT . '/../private_data'));
define('DB_PATH', BASE_DIR . '/signatures.db');
define('LOG_DIR', BASE_DIR . '/logs');
define('TMP_DIR', BASE_DIR . '/tmp');
define('SECRET_KEY_FILE', BASE_DIR . '/secret.key');

// Current database schema version (see runMigrations()).
define('SCHEMA_VERSION', 12);

// ---------------------------------------------------------------------
// 2. DIRECTORY CHECKS
// ---------------------------------------------------------------------
foreach ([BASE_DIR, LOG_DIR, TMP_DIR] as $dir) {
    if (!is_dir($dir) && !@mkdir($dir, 0750, true) && !is_dir($dir)) {
        error_log('CRITICAL: Failed to create directory: ' . $dir);
    }
}

// ---------------------------------------------------------------------
// 3. OPTIONAL LOCAL CONFIGURATION
// ---------------------------------------------------------------------
// private_data/config.local.php may define (all optional):
//   TRUSTED_PROXIES      array of reverse-proxy IPs whose X-Forwarded-* headers are trusted
//   FORCE_HTTPS          bool, redirect HTTP to HTTPS and send HSTS
//   API_ALLOW_HTTP       bool, allow the API over plain HTTP (testing only!)
//   LOG_RETENTION_DAYS   int, how long audit/login logs are kept (default 180)
if (is_file(BASE_DIR . '/config.local.php')) {
    require_once BASE_DIR . '/config.local.php';
}
if (!defined('TRUSTED_PROXIES')) define('TRUSTED_PROXIES', []);
if (!defined('FORCE_HTTPS')) define('FORCE_HTTPS', false);
if (!defined('API_ALLOW_HTTP')) define('API_ALLOW_HTTP', false);
if (!defined('LOG_RETENTION_DAYS')) define('LOG_RETENTION_DAYS', 180);

// ---------------------------------------------------------------------
// 4. ERROR HANDLING (production defaults)
// ---------------------------------------------------------------------
ini_set('display_errors', '0');
ini_set('log_errors', '1');
ini_set('error_log', LOG_DIR . '/php_errors.log');

set_exception_handler(function ($e) {
    error_log('Uncaught ' . get_class($e) . ': ' . $e->getMessage() . ' in ' . $e->getFile() . ':' . $e->getLine());
    if (!headers_sent()) {
        http_response_code(500);
    }
    echo 'An internal error occurred. Please check the server logs.';
    exit(1);
});

// ---------------------------------------------------------------------
// 5. HELPER LIBRARIES
// ---------------------------------------------------------------------
require_once __DIR__ . '/crypto.php';
require_once __DIR__ . '/helpers.php';
require_once __DIR__ . '/signature_addresses.php';
require_once __DIR__ . '/SignatureImages.php';
require_once __DIR__ . '/NotesDxl.php';
require_once __DIR__ . '/i18n.php';

// ---------------------------------------------------------------------
// 6. DATABASE CONNECTION
// ---------------------------------------------------------------------
/**
 * Stops with a short message: HTTP 500 for pages, exit code 2 and STDERR for the
 * command line tools (so cron and monitoring notice the failure).
 */
function subsigFatal(string $message): void
{
    if (PHP_SAPI === 'cli') {
        fwrite(STDERR, $message . "\n");
        exit(2);
    }
    http_response_code(500);
    exit($message);
}

if (!is_writable(BASE_DIR)) {
    error_log('CRITICAL: Web server needs write access to: ' . BASE_DIR);
    subsigFatal('Setup error: the private data directory is not writable. See the server log for details.');
}

try {
    $db = new SQLite3(DB_PATH);
    $db->enableExceptions(true);
    $db->busyTimeout(5000);
    $db->exec('PRAGMA foreign_keys = ON');
    $db->exec('PRAGMA journal_mode = WAL');
    @chmod(DB_PATH, 0640);
} catch (Exception $e) {
    error_log('Database connection error: ' . $e->getMessage());
    subsigFatal('System error. Please check the server logs.');
}

// ---------------------------------------------------------------------
// 7. SCHEMA & MIGRATIONS
// ---------------------------------------------------------------------

/**
 * Adds a column to a table if it does not exist yet.
 */
function addColumnIfMissing(SQLite3 $db, string $table, string $column, string $definition): void
{
    // $table / $column are internal constants, never user input.
    $res = $db->query('PRAGMA table_info(' . $table . ')');
    while ($row = $res->fetchArray(SQLITE3_ASSOC)) {
        if (strcasecmp($row['name'], $column) === 0) {
            return;
        }
    }
    $db->exec('ALTER TABLE ' . $table . ' ADD COLUMN ' . $column . ' ' . $definition);
}

/**
 * Creates / upgrades the database schema. Cheap no-op once up to date.
 */
function runMigrations(SQLite3 $db): void
{
    if ((int)$db->querySingle('PRAGMA user_version') >= SCHEMA_VERSION) {
        return;
    }

    $db->exec('BEGIN IMMEDIATE');
    try {
        // Re-check inside the lock: another request may have migrated meanwhile.
        $version = (int)$db->querySingle('PRAGMA user_version');
        if ($version >= SCHEMA_VERSION) {
            $db->exec('COMMIT');
            return;
        }

        // ---- Version 1: baseline schema ---------------------------------
        $db->exec("CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            email TEXT,
            full_name TEXT,
            role TEXT DEFAULT 'user',
            is_active BOOLEAN DEFAULT 1,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            last_login DATETIME,
            failed_login_attempts INTEGER DEFAULT 0,
            last_failed_login DATETIME,
            account_locked_until DATETIME
        )");

        $db->exec("CREATE TABLE IF NOT EXISTS user_signatures (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            role TEXT,
            email TEXT,
            phone TEXT,
            template TEXT DEFAULT 'signature_default.html',
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        )");

        $db->exec("CREATE TABLE IF NOT EXISTS user_settings (
            user_id INTEGER PRIMARY KEY,
            default_template TEXT DEFAULT 'signature_default.html',
            theme TEXT DEFAULT 'light',
            items_per_page INTEGER DEFAULT 10,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        )");

        $db->exec("CREATE TABLE IF NOT EXISTS system_settings (
            setting_key TEXT PRIMARY KEY,
            setting_value TEXT
        )");
        // New self-registered users are inactive until an admin approves them.
        $db->exec("INSERT OR IGNORE INTO system_settings (setting_key, setting_value) VALUES ('default_user_active', '0')");

        $db->exec("CREATE TABLE IF NOT EXISTS login_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT NOT NULL,
            username TEXT,
            attempted_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            successful BOOLEAN DEFAULT 0,
            user_agent TEXT
        )");

        $db->exec("CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type TEXT NOT NULL,
            user_id INTEGER,
            ip_address TEXT NOT NULL,
            user_agent TEXT,
            details TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
        )");

        $db->exec("CREATE TABLE IF NOT EXISTS mail_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            signature_id INTEGER,
            recipient TEXT,
            status TEXT,
            message TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )");

        // ---- Version 2: LDAP import, API tokens, DB-backed rate limits ---
        // Accounts created by the LDAP import of earlier releases cannot log in
        // with LDAP (login is not implemented); the columns are kept for them.
        addColumnIfMissing($db, 'users', 'auth_source', "TEXT DEFAULT 'local'");
        addColumnIfMissing($db, 'users', 'external_id', 'TEXT');
        addColumnIfMissing($db, 'users', 'ldap_dn', 'TEXT');
        addColumnIfMissing($db, 'users', 'ldap_synced_at', 'DATETIME');
        addColumnIfMissing($db, 'user_signatures', 'source', "TEXT DEFAULT 'manual'");
        addColumnIfMissing($db, 'user_signatures', 'updated_at', 'DATETIME');

        $db->exec("CREATE TABLE IF NOT EXISTS rate_limits (
            rl_key TEXT PRIMARY KEY,
            hits INTEGER NOT NULL DEFAULT 0,
            window_start INTEGER NOT NULL
        )");

        $db->exec("CREATE TABLE IF NOT EXISTS api_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            label TEXT NOT NULL,
            token_hash TEXT UNIQUE NOT NULL,
            token_prefix TEXT NOT NULL,
            scope TEXT NOT NULL DEFAULT 'signatures:read',
            created_by INTEGER,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            expires_at DATETIME,
            last_used_at DATETIME,
            last_used_ip TEXT,
            revoked_at DATETIME,
            FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
        )");

        // ---- Version 3: per-user interface language ----------------------
        addColumnIfMissing($db, 'users', 'language', 'TEXT');

        // ---- Version 4: LDAP import creates signatures only ---------------
        // ldap_key = directory unique ID (or DN) of the entry a signature was
        // imported from, so a repeated import updates instead of duplicating.
        addColumnIfMissing($db, 'user_signatures', 'ldap_key', 'TEXT');
        $db->exec('CREATE INDEX IF NOT EXISTS idx_sig_ldap_key ON user_signatures(user_id, ldap_key)');

        // ---- Version 5: signature tags + filter indexes -------------------
        // Tags are global labels managed by administrators; the map table links
        // them to signatures (rows disappear with the signature or the tag).
        $db->exec("CREATE TABLE IF NOT EXISTS signature_tags (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL COLLATE NOCASE UNIQUE,
            color TEXT NOT NULL DEFAULT 'blue',
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )");
        $db->exec("CREATE TABLE IF NOT EXISTS signature_tag_map (
            signature_id INTEGER NOT NULL,
            tag_id INTEGER NOT NULL,
            PRIMARY KEY (signature_id, tag_id),
            FOREIGN KEY (signature_id) REFERENCES user_signatures(id) ON DELETE CASCADE,
            FOREIGN KEY (tag_id) REFERENCES signature_tags(id) ON DELETE CASCADE
        )");
        $db->exec('CREATE INDEX IF NOT EXISTS idx_tagmap_tag ON signature_tag_map(tag_id)');
        $db->exec('CREATE INDEX IF NOT EXISTS idx_sig_template ON user_signatures(template)');
        $db->exec('CREATE INDEX IF NOT EXISTS idx_sig_source ON user_signatures(source)');

        $db->exec('CREATE INDEX IF NOT EXISTS idx_sig_user ON user_signatures(user_id)');
        $db->exec('CREATE INDEX IF NOT EXISTS idx_sig_email ON user_signatures(email COLLATE NOCASE)');
        $db->exec('CREATE INDEX IF NOT EXISTS idx_users_email ON users(email COLLATE NOCASE)');
        $db->exec('CREATE INDEX IF NOT EXISTS idx_users_external ON users(external_id)');
        $db->exec('CREATE INDEX IF NOT EXISTS idx_login_attempted ON login_attempts(attempted_at)');
        $db->exec('CREATE INDEX IF NOT EXISTS idx_sec_created ON security_events(created_at)');
        $db->exec('CREATE INDEX IF NOT EXISTS idx_mail_created ON mail_logs(created_at)');

        // Encrypt a legacy plaintext SMTP password at rest.
        $smtp = $db->querySingle("SELECT setting_value FROM system_settings WHERE setting_key = 'smtp_pass'");
        if ($smtp !== null && $smtp !== false && $smtp !== '' && !isEncryptedSecret($smtp)) {
            $stmt = $db->prepare("UPDATE system_settings SET setting_value = ? WHERE setting_key = 'smtp_pass'");
            $stmt->bindValue(1, encryptSecret($smtp), SQLITE3_TEXT);
            $stmt->execute();
        }

        // ---- Version 6: agent sync status --------------------------------
        // 1.6.0 created a one-row-per-signature table (signature_sync_status);
        // version 7 replaces it, see below. Only the setting remains here.
        // Admin-configurable: how long a successful report counts as "fresh"
        // before the badge turns stale (yellow) in All Signatures.
        $db->exec("INSERT OR IGNORE INTO system_settings (setting_key, setting_value) VALUES ('status_freshness_hours', '6')");

        // ---- Version 7: per-device sync status ----------------------------
        // One row per (signature, device): every agent install that applied a
        // signature keeps its own last report, so All Signatures can show
        // "2/3 up to date". html_sha256 is the hash of the signature HTML the
        // device applied; comparing it with the current HTML tells whether
        // the device already has the latest version.
        $db->exec("CREATE TABLE IF NOT EXISTS signature_device_status (
            signature_id INTEGER NOT NULL,
            device_id TEXT NOT NULL,
            status TEXT NOT NULL,
            message TEXT,
            agent_version TEXT,
            html_sha256 TEXT,
            synced_at DATETIME NOT NULL,
            PRIMARY KEY (signature_id, device_id),
            FOREIGN KEY (signature_id) REFERENCES user_signatures(id) ON DELETE CASCADE
        )");
        $db->exec('CREATE INDEX IF NOT EXISTS idx_devstatus_synced ON signature_device_status(synced_at)');
        // Carry over the reports of a 1.6.0 installation, then drop the old table.
        if ($db->querySingle("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'signature_sync_status'")) {
            $db->exec("INSERT OR IGNORE INTO signature_device_status
                         (signature_id, device_id, status, message, agent_version, html_sha256, synced_at)
                       SELECT signature_id, COALESCE(NULLIF(device_id, ''), 'unknown'), status, message, agent_version, NULL, synced_at
                         FROM signature_sync_status");
            $db->exec('DROP TABLE signature_sync_status');
        }
        // Devices that have not reported for this many days are no longer
        // counted (e.g. a replaced laptop) and their rows are pruned.
        $db->exec("INSERT OR IGNORE INTO system_settings (setting_key, setting_value) VALUES ('status_device_retention_days', '30')");

        // ---- Version 8: API request log -----------------------------------
        // One row per API request of a client (desktop agent, Domino agent,
        // scripts), shown under System Logs -> API Requests. Never stores the
        // token itself: token_id/token_label identify it (label is a snapshot,
        // so the row stays readable after the token is deleted). "result" is
        // the internal outcome (e.g. token_revoked), which can be more precise
        // than the deliberately generic error the client receives.
        $db->exec("CREATE TABLE IF NOT EXISTS api_request_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            token_id INTEGER,
            token_label TEXT,
            method TEXT NOT NULL,
            endpoint TEXT NOT NULL,
            http_status INTEGER NOT NULL,
            result TEXT NOT NULL,
            items INTEGER,
            device_id TEXT,
            client TEXT,
            ip_address TEXT,
            duration_ms INTEGER
        )");
        $db->exec('CREATE INDEX IF NOT EXISTS idx_apilog_created ON api_request_log(created_at)');
        // all = every request, errors = only failed requests, off = nothing
        $db->exec("INSERT OR IGNORE INTO system_settings (setting_key, setting_value) VALUES ('api_log_mode', 'all')");
        $db->exec("INSERT OR IGNORE INTO system_settings (setting_key, setting_value) VALUES ('api_log_retention_days', '30')");

        // ---- Version 9: embedded template images for the API ---------------
        // Images referenced by signatures, delivered Base64-encoded through
        // the API (?images=meta|inline and GET /api/v1/images/{sha256}) for
        // clients that cannot download images themselves (HCL Notes/Domino).
        // One row per image source (a local file, a data: URI or a remote URL
        // on an allowed host); failures are cached too, so a broken URL is not
        // fetched on every request. Remote images are only fetched from the
        // hosts listed in the setting image_embed_hosts (empty = none).
        $db->exec("CREATE TABLE IF NOT EXISTS image_cache (
            source_hash TEXT PRIMARY KEY,
            source TEXT NOT NULL,
            status TEXT NOT NULL,
            sha256 TEXT,
            content_type TEXT,
            size INTEGER,
            data BLOB,
            fetched_at INTEGER NOT NULL
        )");
        $db->exec('CREATE INDEX IF NOT EXISTS idx_imgcache_sha ON image_cache(sha256)');
        $db->exec("INSERT OR IGNORE INTO system_settings (setting_key, setting_value) VALUES ('image_embed_hosts', '')");

        // ---- Version 10: optional fields, active flag, Google Workspace ----
        // mobile / custom: optional per-signature fields ({{MOBILE}}, {{CUSTOM}}).
        // is_active: 0 = the signature is kept but not handed to the clients
        // (agents, Gmail); existing signatures stay active.
        addColumnIfMissing($db, 'user_signatures', 'mobile', "TEXT DEFAULT ''");
        addColumnIfMissing($db, 'user_signatures', 'custom', "TEXT DEFAULT ''");
        addColumnIfMissing($db, 'user_signatures', 'is_active', 'INTEGER NOT NULL DEFAULT 1');
        $db->exec('CREATE INDEX IF NOT EXISTS idx_sig_active ON user_signatures(is_active)');
        $db->exec("INSERT OR IGNORE INTO system_settings (setting_key, setting_value) VALUES ('custom_field_label', '')");
        // One row per Gmail mailbox SubSignature manages: what was written last
        // (hash of the HTML sent to Google) and the signature found there before
        // the first change, so it can be put back.
        $db->exec("CREATE TABLE IF NOT EXISTS gmail_mailboxes (
            email TEXT PRIMARY KEY,
            signature_id INTEGER,
            sent_sha256 TEXT,
            backup_html TEXT,
            backup_saved_at DATETIME,
            last_status TEXT,
            last_message TEXT,
            synced_at DATETIME
        )");

        // ---- Version 11: scheduled LDAP import -----------------------------
        // ldap_auto_off = 1: the scheduled import deactivated this signature
        // because its directory entry was gone. Only such signatures are
        // switched on again when the entry comes back; a signature an
        // administrator deactivated by hand (0) is never touched.
        addColumnIfMissing($db, 'user_signatures', 'ldap_auto_off', 'INTEGER NOT NULL DEFAULT 0');
        $db->exec("INSERT OR IGNORE INTO system_settings (setting_key, setting_value) VALUES ('ldap_sched_enabled', '0')");

        // ---- Version 12: email address rules (2.1.1) -------------------------
        // Duplicate checks compare addresses case-insensitively (NOCASE); the
        // index keeps that fast also for large imports.
        $db->exec('CREATE INDEX IF NOT EXISTS idx_signatures_email_nocase ON user_signatures(email COLLATE NOCASE)');
        $db->exec("INSERT OR IGNORE INTO system_settings (setting_key, setting_value) VALUES ('signature_own_address_only', '1')");
        $db->exec("INSERT OR IGNORE INTO system_settings (setting_key, setting_value) VALUES ('signature_duplicate_policy', 'deactivate')");

        $db->exec('PRAGMA user_version = ' . (int)SCHEMA_VERSION);
        $db->exec('COMMIT');
    } catch (Exception $e) {
        $db->exec('ROLLBACK');
        error_log('Migration failed: ' . $e->getMessage());
        subsigFatal('System error: database migration failed. Please check the server logs.');
    }
}

runMigrations($db);
