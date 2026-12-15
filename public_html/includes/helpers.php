<?php
/**
 * includes/helpers.php
 *
 * Shared helper functions used by the web UI and the API: output escaping,
 * request info, settings, validation, template handling, rate limiting and
 * audit logging.
 *
 * Functions here must not depend on a session; session-aware helpers live in
 * config.php. Functions that need the database use the global $db at call
 * time (it is created in bootstrap.php after this file is loaded).
 */

// ---------------------------------------------------------------------
// 1. OUTPUT & REQUEST HELPERS
// ---------------------------------------------------------------------

/**
 * HTML-escapes a value for safe output (HTML body and quoted attributes).
 */
function e($value): string
{
    return htmlspecialchars((string)$value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/** Flags for JSON embedded in a page: "<", ">", "&" and quotes never appear literally. */
const JSON_PAGE_FLAGS = JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP
    | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_INVALID_UTF8_SUBSTITUTE;

/**
 * Hands data to the page scripts as a JSON data block. The browser never
 * executes it (so it is allowed by a Content-Security-Policy without
 * 'unsafe-inline'), and the flags above keep "</script>" or quotes in a value
 * from ending the block. The scripts read it with JSON.parse(el.textContent).
 */
function jsonDataBlock(string $id, $value): string
{
    return '<script type="application/json" id="' . e($id) . '">' . json_encode($value, JSON_PAGE_FLAGS) . '</script>';
}

/**
 * Renders one status message box: green "success", red "error", yellow
 * "warning" or blue "info". Every page uses this helper (and js/alerts.js for
 * messages created in the browser), so messages look the same everywhere.
 *
 * $text is plain text: it is escaped here and line breaks are kept.
 * Use alertBoxHtml() only for markup that is already escaped.
 */
function alertBox(string $type, string $text): string
{
    return alertBoxHtml($type, nl2br(e($text), false));
}

/**
 * Like alertBox(), but $html is inserted as is: the caller must have escaped
 * every dynamic part of it.
 */
function alertBoxHtml(string $type, string $html): string
{
    $icons = [
        'success' => 'check-circle',
        'error'   => 'exclamation-circle',
        'warning' => 'exclamation-triangle',
        'info'    => 'info-circle',
    ];
    if (!isset($icons[$type])) {
        $type = 'info';
    }
    // Errors and warnings are announced immediately by screen readers.
    $role = ($type === 'error' || $type === 'warning') ? 'alert' : 'status';
    return '<div class="alert alert-' . $type . '" role="' . $role . '">'
         . '<i class="fas fa-' . $icons[$type] . '" aria-hidden="true"></i>'
         . '<div class="alert-text">' . $html . '</div></div>';
}

/**
 * The usual pair of flash messages of a page: success first, then error.
 * Empty messages are skipped.
 */
function flashAlerts(?string $success, ?string $error): string
{
    $out = '';
    if ((string)$success !== '') {
        $out .= alertBox('success', (string)$success);
    }
    if ((string)$error !== '') {
        $out .= alertBox('error', (string)$error);
    }
    return $out;
}

/**
 * Returns a versioned URL for a static asset (CSS/JS) relative to the web
 * root, e.g. "css/style.css?v=1731150000".
 *
 * The version is the file's modification time, so browsers (Firefox in
 * particular tends to keep stylesheets for a long time) fetch the new file
 * as soon as it changes on the server, e.g. after an update. Falls back to
 * APP_VERSION if the file cannot be stat'ed. The result is already
 * HTML-escaped and safe to use in an attribute.
 */
function assetUrl(string $path): string
{
    $file = APP_ROOT . '/' . $path;
    $mtime = is_file($file) ? @filemtime($file) : false;
    $version = $mtime ? (string)$mtime : (defined('APP_VERSION') ? (string)APP_VERSION : '0');
    return e($path . '?v=' . $version);
}

/**
 * Legacy helper kept for compatibility: trims and HTML-escapes input.
 */
function sanitizeInput($input)
{
    if (is_array($input)) {
        return array_map('sanitizeInput', $input);
    }
    return htmlspecialchars(trim((string)$input), ENT_QUOTES, 'UTF-8');
}

/**
 * True if the current request was made over HTTPS (also behind a trusted
 * reverse proxy that sets X-Forwarded-Proto).
 */
function isHttpsRequest(): bool
{
    if (!empty($_SERVER['HTTPS']) && strtolower((string)$_SERVER['HTTPS']) !== 'off') {
        return true;
    }
    if ((int)($_SERVER['SERVER_PORT'] ?? 0) === 443) {
        return true;
    }
    if (isTrustedProxy($_SERVER['REMOTE_ADDR'] ?? '')
        && strtolower((string)($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '')) === 'https') {
        return true;
    }
    return false;
}

function isTrustedProxy(string $ip): bool
{
    return $ip !== '' && in_array($ip, TRUSTED_PROXIES, true);
}

/**
 * Returns the client IP. X-Forwarded-For is only honoured when the direct peer
 * is a configured trusted proxy (TRUSTED_PROXIES in config.local.php).
 */
function getClientIp(): string
{
    $remote = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
    if (!isTrustedProxy($remote) || empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
        return $remote;
    }
    // Walk the chain from the right and return the first address that is not
    // one of our own proxies (the left-most entries are client controlled).
    $chain = array_reverse(array_map('trim', explode(',', $_SERVER['HTTP_X_FORWARDED_FOR'])));
    foreach ($chain as $ip) {
        if (filter_var($ip, FILTER_VALIDATE_IP) && !isTrustedProxy($ip)) {
            return $ip;
        }
    }
    return $remote;
}

// ---------------------------------------------------------------------
// 2. SETTINGS
// ---------------------------------------------------------------------

function getSetting($db, string $key, string $default = ''): string
{
    $stmt = $db->prepare('SELECT setting_value FROM system_settings WHERE setting_key = ?');
    $stmt->bindValue(1, $key, SQLITE3_TEXT);
    $row = $stmt->execute()->fetchArray(SQLITE3_ASSOC);
    return ($row && $row['setting_value'] !== null) ? (string)$row['setting_value'] : $default;
}

/**
 * Self-registration on the login page. Off unless an administrator enables it
 * (Admin -> Configuration): SubSignature is an admin tool, and an open sign-up
 * would give anyone on the network an account.
 */
function registrationAllowed($db): bool
{
    return getSetting($db, 'allow_registration', '0') === '1';
}

function setSetting($db, string $key, string $value): void
{
    $stmt = $db->prepare('INSERT OR REPLACE INTO system_settings (setting_key, setting_value) VALUES (?, ?)');
    $stmt->bindValue(1, $key, SQLITE3_TEXT);
    $stmt->bindValue(2, $value, SQLITE3_TEXT);
    $stmt->execute();
}

// ---------------------------------------------------------------------
// 3. VALIDATION
// ---------------------------------------------------------------------

/**
 * Removes control characters, trims whitespace and limits the length.
 */
function cleanText($value, int $maxLength = 255): string
{
    $value = (string)$value;
    // Strip C0/C1 control characters (keeps normal Unicode text).
    $value = preg_replace('/[\x00-\x1F\x7F]/u', ' ', $value) ?? '';
    $value = trim(preg_replace('/\s+/u', ' ', $value) ?? '');
    if (mb_strlen($value, 'UTF-8') > $maxLength) {
        $value = mb_substr($value, 0, $maxLength, 'UTF-8');
    }
    return $value;
}

/**
 * Like cleanText() but keeps line breaks (for addresses, disclaimers).
 */
function cleanMultilineText($value, int $maxLength = 1000): string
{
    $value = str_replace(["\r\n", "\r"], "\n", (string)$value);
    // Strip control characters except newline, collapse blank-line runs.
    $value = preg_replace('/[\x00-\x09\x0B-\x1F\x7F]/u', ' ', $value) ?? '';
    $lines = array_map(function ($line) {
        return trim(preg_replace('/[ \t]+/u', ' ', $line) ?? '');
    }, explode("\n", $value));
    $value = trim(preg_replace("/\n{3,}/", "\n\n", implode("\n", $lines)) ?? '');
    if (mb_strlen($value, 'UTF-8') > $maxLength) {
        $value = mb_substr($value, 0, $maxLength, 'UTF-8');
    }
    return $value;
}

/**
 * Company-wide values for the placeholders {{COMPANY}}, {{WEBSITE}},
 * {{ADDRESS}} and {{DISCLAIMER}} (Admin -> System Configuration).
 * Keys are lower case; values are plain text (escape when rendering).
 */
function companyFields(): array
{
    static $fields = null;
    if ($fields === null) {
        global $db;
        $fields = ['company' => '', 'website' => '', 'address' => '', 'disclaimer' => ''];
        if (isset($db) && $db instanceof SQLite3) {
            foreach ($fields as $key => $_) {
                $fields[$key] = getSetting($db, 'company_' . $key, '');
            }
        }
    }
    return $fields;
}

/** Maximum length of the optional custom field ({{CUSTOM}}). */
const SIGNATURE_CUSTOM_MAX = 150;

/**
 * Whether a signature field must be filled in on the forms (generator, edit
 * dialog, CSV import). Name and email are always required; job title and phone
 * are required unless the administrator made them optional (Admin ->
 * Configuration -> Signature fields). Mobile and the custom field are always
 * optional. Default: as before 2.0 (job title and phone required).
 */
function signatureFieldRequired(string $field): bool
{
    static $cache = [];
    if ($field === 'name' || $field === 'email') {
        return true;
    }
    if ($field !== 'role' && $field !== 'phone') {
        return false;
    }
    if (!isset($cache[$field])) {
        global $db;
        $cache[$field] = !(isset($db) && $db instanceof SQLite3) || getSetting($db, 'required_' . $field, '1') !== '0';
    }
    return $cache[$field];
}

/**
 * Validates and normalises the signature fields.
 *
 * name and email are always required; role and phone as configured
 * (signatureFieldRequired()); mobile and custom are always optional (an empty
 * value simply leaves the placeholder empty).
 *
 * @param array $input           Raw input with keys name, role, email, phone, mobile, custom
 * @param bool  $applyRequired   true: role/phone required as configured (forms, CSV);
 *                               false: never required (LDAP import)
 * @return array [cleanFields, errors]
 */
function validateSignatureFields(array $input, bool $applyRequired = true): array
{
    $clean = [
        'name'   => cleanText($input['name'] ?? '', 100),
        'role'   => cleanText($input['role'] ?? '', 100),
        'email'  => cleanText($input['email'] ?? '', 254),
        'phone'  => cleanText($input['phone'] ?? '', 30),
        'mobile' => cleanText(is_string($input['mobile'] ?? '') ? ($input['mobile'] ?? '') : '', 30),
        'custom' => cleanText(is_string($input['custom'] ?? '') ? ($input['custom'] ?? '') : '', SIGNATURE_CUSTOM_MAX),
    ];
    $errors = [];

    if ($clean['name'] === '') {
        $errors[] = t('Name is required.');
    }
    if ($applyRequired && $clean['role'] === '' && signatureFieldRequired('role')) {
        $errors[] = t('Role is required.');
    }
    if ($clean['email'] === '' || !filter_var($clean['email'], FILTER_VALIDATE_EMAIL)) {
        $errors[] = t('A valid email address is required.');
    }
    if ($applyRequired && $clean['phone'] === '' && signatureFieldRequired('phone')) {
        $errors[] = t('Phone number is required.');
    }
    if ($clean['phone'] !== '' && !isValidPhoneNumber($clean['phone'])) {
        $errors[] = t('Invalid phone number format.');
    }
    if ($clean['mobile'] !== '' && !isValidPhoneNumber($clean['mobile'])) {
        $errors[] = t('Invalid mobile number format.');
    }
    return [$clean, $errors];
}

/**
 * Phone and mobile numbers: digits, spaces and + - ( ) / . only, 5-30
 * characters, at least three digits.
 */
function isValidPhoneNumber(string $value): bool
{
    return preg_match('/^[\+\d\s\-\(\)\/\.]{5,30}$/', $value) === 1
        && strlen((string)preg_replace('/\D/', '', $value)) >= 3;
}

/**
 * Label of the optional custom field ({{CUSTOM}}) in the forms. Set by the
 * administrator (System Configuration); a neutral default otherwise.
 */
function customFieldLabel(): string
{
    static $label = null;
    if ($label === null) {
        global $db;
        $label = (isset($db) && $db instanceof SQLite3) ? getSetting($db, 'custom_field_label', '') : '';
        if ($label === '') {
            $label = t('Additional information');
        }
    }
    return $label;
}

/**
 * Password policy shared by registration, installer, password change and
 * admin password reset. Returns a list of error messages (empty = OK).
 */
const PASSWORD_MAX_BYTES = 72;

function validatePasswordPolicy($password): array
{
    $password = (string)$password;
    $errors = [];
    if (strlen($password) < 8) $errors[] = t('Password must be at least 8 characters');
    // bcrypt (PASSWORD_DEFAULT) only uses the first 72 bytes: anything after
    // them would look like protection without being any.
    if (strlen($password) > PASSWORD_MAX_BYTES) $errors[] = t('Password must not be longer than {bytes} bytes (letters with accents or other scripts count as 2 or more)', ['bytes' => PASSWORD_MAX_BYTES]);
    if (!preg_match('/[A-Z]/', $password)) $errors[] = t('At least one uppercase letter');
    if (!preg_match('/[a-z]/', $password)) $errors[] = t('At least one lowercase letter');
    if (!preg_match('/[0-9]/', $password)) $errors[] = t('At least one number');
    return $errors;
}

// Roles (see config.php for what each may do). Kept here, without a session,
// so the command-line tools and the tests use the same whitelist.
const ROLE_ADMIN      = 'admin';
const ROLE_TECHNICIAN = 'technician';
const ROLE_USER       = 'user';

/** Roles that may be stored in users.role (whitelist for every write). */
function validRoles(): array
{
    return [ROLE_USER, ROLE_TECHNICIAN, ROLE_ADMIN];
}

function isValidRole($role): bool
{
    return is_string($role) && in_array($role, validRoles(), true);
}

/**
 * Local usernames: letters, digits, underscore, dot, hyphen and @ (so that
 * directory account names such as "john.doe" are possible).
 */
function isValidUsername($username): bool
{
    return is_string($username) && preg_match('/^[A-Za-z0-9_.@\-]{3,64}$/', $username) === 1;
}

/**
 * Neutralises spreadsheet formula injection for CSV exports. Values that
 * start with = + - @ (or tab / CR) get a leading apostrophe, except values
 * that are plain phone numbers.
 */
function csvSafeCell($value): string
{
    $value = (string)$value;
    if ($value === '') {
        return $value;
    }
    if (preg_match('/^[=+\-@\t\r]/', $value) && !preg_match('/^\+?[\d\s()\-\/.]+$/', $value)) {
        return "'" . $value;
    }
    return $value;
}

// ---------------------------------------------------------------------
// 4. FILE SYSTEM & TEMPLATES
// ---------------------------------------------------------------------

/**
 * True if $path lies inside $dir (both are resolved with realpath first).
 * Uses a separator-aware comparison so "/var/www/tpl_evil" is not "inside"
 * "/var/www/tpl".
 */
function isPathInside(string $path, string $dir): bool
{
    $realPath = realpath($path);
    $realDir  = realpath($dir);
    if ($realPath === false || $realDir === false) {
        return false;
    }
    $realDir = rtrim($realDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
    return strpos($realPath, $realDir) === 0;
}

/**
 * Valid signature template file name (no path, signature_ prefix, .html).
 */
function isValidTemplateName($name): bool
{
    return is_string($name) && preg_match('/^signature_[A-Za-z0-9_\-]{1,80}\.html$/', $name) === 1;
}

/**
 * Templates the admin may edit in the editor: signature templates plus the
 * notification mail wrapper.
 */
function isEditableTemplateName($name): bool
{
    return isValidTemplateName($name) || $name === 'email_notification.html';
}

/**
 * Lists all signature templates (file names), sorted.
 */
function listSignatureTemplates(): array
{
    $result = [];
    foreach (glob(TEMPLATES_DIR . '/signature_*.html') ?: [] as $file) {
        $name = basename($file);
        if (isValidTemplateName($name) && is_file($file)) {
            $result[] = $name;
        }
    }
    sort($result);
    return $result;
}

/**
 * Human readable template title, e.g. "signature_modern_blue.html" -> "Modern blue".
 */
function templateDisplayName(string $filename): string
{
    return ucfirst(str_replace(['signature_', '.html', '_'], ['', '', ' '], $filename));
}

/**
 * The system-wide default template (set by an admin), validated.
 */
function getDefaultTemplateName(): string
{
    $configFile = TEMPLATES_DIR . '/default_config.txt';
    if (is_file($configFile)) {
        $name = trim((string)file_get_contents($configFile));
        if (isValidTemplateName($name) && is_file(TEMPLATES_DIR . '/' . $name)) {
            return $name;
        }
    }
    if (is_file(TEMPLATES_DIR . '/signature_default.html')) {
        return 'signature_default.html';
    }
    $all = listSignatureTemplates();
    return $all[0] ?? 'signature_default.html';
}

/**
 * Returns an existing, valid template name; falls back to the default.
 */
function resolveTemplateName($name): string
{
    if (isValidTemplateName($name) && is_file(TEMPLATES_DIR . '/' . $name) && isPathInside(TEMPLATES_DIR . '/' . $name, TEMPLATES_DIR)) {
        return $name;
    }
    return getDefaultTemplateName();
}

/**
 * Reads a signature template (with fallback to the default template).
 */
function loadSignatureTemplate($name): string
{
    $resolved = resolveTemplateName($name);
    $path = TEMPLATES_DIR . '/' . $resolved;
    if (is_file($path) && isPathInside($path, TEMPLATES_DIR)) {
        return (string)file_get_contents($path);
    }
    return '';
}

/**
 * Fills a template with signature data. All values are HTML-escaped and the
 * replacement happens in a single pass, so a value like "{{EMAIL}}" inside a
 * name is not expanded a second time.
 *
 * Per-signature placeholders: {{NAME}} {{ROLE}} {{EMAIL}} {{PHONE}} {{PHONE_CLEAN}}
 *                              {{MOBILE}} {{MOBILE_CLEAN}} {{CUSTOM}} (the last three optional)
 * Company-wide placeholders:   {{COMPANY}} {{WEBSITE}} {{ADDRESS}} {{DISCLAIMER}}
 * (ADDRESS and DISCLAIMER keep their line breaks as <br>.)
 * Optional parts: {{#MOBILE}}...{{/MOBILE}} (see applyTemplateSections()).
 */
function renderSignatureHtml(string $template, array $fields): string
{
    $phone  = (string)($fields['phone'] ?? '');
    $mobile = (string)($fields['mobile'] ?? '');
    $company = companyFields();
    $values = [
        'NAME'         => (string)($fields['name'] ?? ''),
        'ROLE'         => (string)($fields['role'] ?? ''),
        'EMAIL'        => (string)($fields['email'] ?? ''),
        'PHONE'        => $phone,
        'PHONE_CLEAN'  => (string)preg_replace('/[^0-9+]/', '', $phone),
        'MOBILE'       => $mobile,
        'MOBILE_CLEAN' => (string)preg_replace('/[^0-9+]/', '', $mobile),
        'CUSTOM'       => (string)($fields['custom'] ?? ''),
        'COMPANY'      => (string)$company['company'],
        'WEBSITE'      => (string)$company['website'],
        'ADDRESS'      => (string)$company['address'],
        'DISCLAIMER'   => (string)$company['disclaimer'],
    ];
    $template = applyTemplateSections($template, $values);
    $map = [];
    foreach ($values as $key => $value) {
        // ADDRESS and DISCLAIMER keep their line breaks as <br>.
        $map['{{' . $key . '}}'] = ($key === 'ADDRESS' || $key === 'DISCLAIMER') ? nl2br(e($value), false) : e($value);
    }
    // The result is sanitised once more: a placeholder used as a whole URL (href="{{ROLE}}")
    // must not be able to smuggle in a "javascript:" value from the data.
    return sanitizeTemplateHtml(strtr($template, $map));
}

/**
 * Optional parts of a template ("hide when empty"). Two forms, usable for every
 * placeholder name:
 *
 *  1. Text sections: {{#MOBILE}}...{{/MOBILE}} keeps its content only when the
 *     field has a value, {{^MOBILE}}...{{/MOBILE}} only when it is empty. The
 *     markers are plain text (untouched by the template sanitiser); sections of
 *     different fields may be nested.
 *  2. Whole elements: <tr data-if-filled="PHONE"> (or on p, div, li, span, img,
 *     table, ...) keeps the element only when the field has a value,
 *     data-if-empty only when it is empty. Several names ("PHONE MOBILE"):
 *     data-if-filled = at least one has a value, data-if-empty = all are empty.
 *     An attribute survives the WYSIWYG editor, unlike text markers between
 *     table rows (which a browser moves out of the table).
 *
 * Only markers, attributes and the content of hidden parts are removed -
 * nothing is inserted, and the result is sanitised again afterwards anyway.
 * Unbalanced or unknown markers are removed so they never show up in a mail.
 * js/safe-html.js does exactly the same for the live previews.
 */
function applyTemplateSections(string $template, array $values): string
{
    $template = applyTemplateTextSections($template, $values);
    return applyTemplateConditionalElements($template, $values);
}

/** True when the field has a value (whitespace only counts as empty). */
function templateFieldFilled(array $values, string $key): bool
{
    return trim((string)($values[$key] ?? '')) !== '';
}

/** Form 1 of applyTemplateSections(): {{#KEY}}...{{/KEY}} and {{^KEY}}...{{/KEY}}. */
function applyTemplateTextSections(string $template, array $values): string
{
    if (strpos($template, '{{#') === false && strpos($template, '{{^') === false) {
        return $template;
    }
    $re = '/\{\{([#^])([A-Z_]{1,20})\}\}((?:(?!\{\{[#^]\2\}\}).)*?)\{\{\/\2\}\}/s';
    for ($i = 0; $i < 10; $i++) {
        $next = preg_replace_callback($re, function (array $m) use ($values): string {
            return ($m[1] === '#') === templateFieldFilled($values, $m[2]) ? $m[3] : '';
        }, $template);
        if ($next === null) {
            break;            // regex engine gave up: fall through to the clean-up below
        }
        if ($next === $template) {
            break;
        }
        $template = $next;
    }
    // Left-over markers (unbalanced, misspelt) are dropped.
    return (string)preg_replace('/\{\{[#^\/][A-Z_]{1,20}\}\}/', '', $template);
}

/** Elements without an end tag. */
const TEMPLATE_VOID_TAGS = ['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'source', 'track', 'wbr'];

/**
 * Form 2 of applyTemplateSections(): elements with data-if-filled / data-if-empty.
 * String based (no DOM) and therefore identical in PHP and JavaScript.
 */
function applyTemplateConditionalElements(string $html, array $values): string
{
    if (stripos($html, 'data-if-') === false) {
        return $html;
    }
    $startRe = '#<([a-zA-Z][a-zA-Z0-9]*)\b[^>]*?(\s+data-if-(filled|empty)\s*=\s*"([A-Z_]{1,20}(?: [A-Z_]{1,20}){0,5})")[^>]*>#';
    $pos = 0;
    for ($guard = 0; $guard < 1000; $guard++) {
        if (!preg_match($startRe, $html, $m, PREG_OFFSET_CAPTURE, $pos)) {
            break;
        }
        $tagStart = $m[0][1];
        $tagText = $m[0][0];
        $tagName = strtolower($m[1][0]);
        $keys = explode(' ', $m[4][0]);
        $anyFilled = false;
        foreach ($keys as $k) {
            if (templateFieldFilled($values, $k)) {
                $anyFilled = true;
                break;
            }
        }
        $keep = ($m[3][0] === 'filled') ? $anyFilled : !$anyFilled;
        if ($keep) {
            // Keep the element, drop only the attribute: the tag is then exactly what it was without it.
            $clean = substr($tagText, 0, $m[2][1] - $tagStart) . substr($tagText, $m[2][1] - $tagStart + strlen($m[2][0]));
            $html = substr($html, 0, $tagStart) . $clean . substr($html, $tagStart + strlen($tagText));
            $pos = $tagStart + strlen($clean);
            continue;
        }
        $end = $tagStart + strlen($tagText);
        if (!in_array($tagName, TEMPLATE_VOID_TAGS, true) && !preg_match('#/\s*>$#', $tagText)) {
            $close = templateMatchingEndTag($html, $tagName, $end);
            // Without a matching end tag only the start tag goes (fail-safe, never more).
            if ($close !== -1) {
                $end = $close;
            }
        }
        $html = substr($html, 0, $tagStart) . substr($html, $end);
        $pos = $tagStart;
    }
    return $html;
}

/**
 * Position right after the end tag that closes the element opened before
 * $from (same tag name, nesting counted), or -1.
 */
function templateMatchingEndTag(string $html, string $tagName, int $from): int
{
    $depth = 1;
    $re = '#<(/?)' . preg_quote($tagName, '#') . '\b[^>]*>#i';
    while (preg_match($re, $html, $m, PREG_OFFSET_CAPTURE, $from)) {
        $from = $m[0][1] + strlen($m[0][0]);
        if ($m[1][0] === '/') {
            if (--$depth === 0) {
                return $from;
            }
        } elseif (!preg_match('#/\s*>$#', $m[0][0])) {
            $depth++;
        }
    }
    return -1;
}

/**
 * Renders a stored signature row (user_signatures) to a final HTML fragment:
 * template lookup with fallback, server-side sanitising, escaped placeholders.
 */
function renderStoredSignature(array $sig): string
{
    $template = sanitizeTemplateHtml(loadSignatureTemplate($sig['template'] ?? ''));
    return renderSignatureHtml($template, $sig);
}

/**
 * SHA-256 (hex) of the rendered signature HTML. The API hands this value to the
 * agent (html_sha256), the agent reports it back with its status, and All
 * Signatures compares it with the current value: equal means the device has
 * the latest version. Template, company-setting and field changes all change
 * the hash, so every kind of edit is detected.
 */
function signatureHtmlSha256(array $sig): string
{
    return hash('sha256', renderStoredSignature($sig));
}

/**
 * Builds a safe ASCII file name part from free text.
 */
function safeFileNamePart($text, string $fallback = 'signature'): string
{
    $clean = trim((string)preg_replace('/[^a-z0-9]+/i', '_', strtolower((string)$text)), '_');
    return $clean === '' ? $fallback : substr($clean, 0, 60);
}

/**
 * Removes active content from template HTML.
 *
 * Templates are written by administrators AND technicians and are rendered in other
 * people's browsers, mails and downloads, so this is a security boundary. It is applied
 * when a template is saved, imported, previewed, sent and rendered, which also cleans
 * templates that were stored by an older version.
 *
 * The HTML is tokenised (comments, tags, quoted attribute values) and every start tag is
 * REBUILT from the attributes that were actually parsed - always double-quoted. What the
 * browser sees is therefore exactly what was inspected, so tricks like <img/onerror=...>,
 * <img src="x"onerror=...>, a ">" inside an attribute value or entity-encoded
 * "javascript:" URLs do not get through. In detail it
 *   - removes scripts, frames, plug-ins, forms, SVG/MathML, templates and other raw-text or
 *     foreign-content elements together with their content,
 *   - drops event handler attributes (on*), srcdoc, invalid attribute names,
 *   - allows only safe URL schemes in href/src/... (data: only for images),
 *   - cleans <style> blocks and style attributes (no @import, expression(), behavior, ...),
 *   - escapes a "<" that does not form a complete tag, and fails closed (returns '')
 *     when the regular expression engine gives up.
 * The browser side additionally sanitises through js/safe-html.js, and standalone previews
 * are sandboxed by a Content-Security-Policy.
 */
function sanitizeTemplateHtml(string $html): string
{
    // Quote-aware attribute section of a tag (a ">" inside quotes does not end the tag).
    $attrs = '(?:[^>"\']|"[^"]*"|\'[^\']*\')*';

    $html = str_replace("\0", '', $html);

    // 1. Elements that are removed together with their content. Repeated, so that
    //    split constructions like <scr<script>ipt> collapse completely.
    $withContent = 'script|iframe|frameset|frame|object|embed|applet|form|textarea|select|button|'
                 . 'svg|math|noscript|noembed|noframes|xmp|title|template';
    $re = '#<\s*(' . $withContent . ')\b' . $attrs . '>.*?<\s*/\s*\1\s*>#is';
    for ($i = 0; $i < 20; $i++) {
        $next = preg_replace($re, '', $html);
        if ($next === null) {
            return '';
        }
        if ($next === $html) {
            break;
        }
        $html = $next;
    }

    // 2. <style> blocks: the content is raw text for the browser, so it is cleaned separately
    //    (an unclosed block runs to the end of the document).
    $html = preg_replace_callback(
        '#(<style\b' . $attrs . '>)(.*?)(?:<\s*/\s*style\s*>|\z)#is',
        function (array $m): string {
            return $m[1] . sanitizeTemplateCss($m[2]) . '</style>';
        },
        $html
    );
    if ($html === null) {
        return '';
    }

    // 3. Tokenise and rebuild.
    $dropTags = array_flip([
        'script', 'iframe', 'frameset', 'frame', 'object', 'embed', 'applet', 'form', 'input', 'textarea',
        'select', 'option', 'optgroup', 'button', 'base', 'link', 'svg', 'math', 'noscript', 'noembed',
        'noframes', 'xmp', 'title', 'template', 'plaintext', 'audio', 'video', 'source', 'track', 'canvas',
        'portal', 'bgsound', 'isindex', 'keygen',
    ]);
    $urlAttrs = array_flip([
        'href', 'src', 'action', 'formaction', 'background', 'poster', 'xlink:href', 'data', 'cite',
        'longdesc', 'lowsrc', 'dynsrc', 'ping', 'codebase', 'manifest', 'profile', 'usemap', 'icon',
    ]);

    // comment (browser-compatible endings: "-->", "--!>", "<!-->", "<!--->") | <!doctype> and
    // <![if ...] markers | processing instruction | end tag | start tag | stray "<"
    $token = '#<!--(?:-?>|.*?--!?>)|<![^>]*>|<\?[^>]*>|</[a-zA-Z][^>]*>|<([a-zA-Z][a-zA-Z0-9:_-]*)(' . $attrs . ')>|<(?=[a-zA-Z/!?])#s';

    $out = preg_replace_callback($token, function (array $m) use ($dropTags, $urlAttrs): string {
        $tok = $m[0];
        if (strncmp($tok, '<!', 2) === 0) {
            return $tok;                       // comments, doctype, conditional-comment markers
        }
        if (strncmp($tok, '<?', 2) === 0) {
            return '';
        }
        if (strncmp($tok, '</', 2) === 0) {
            if (preg_match('#^</([a-zA-Z][a-zA-Z0-9:_-]*)#', $tok, $n) === 1 && !isset($dropTags[strtolower($n[1])])) {
                return '</' . $n[1] . '>';     // attributes on end tags are meaningless
            }
            return '';
        }
        if (!isset($m[1]) || $m[1] === '') {
            return '&lt;';                     // a "<" that is not part of a complete tag
        }

        $name = strtolower($m[1]);
        if (isset($dropTags[$name])) {
            return '';
        }

        preg_match_all(
            '#([^\s"\'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s"\'=<>`]+)))?#',
            $m[2],
            $found,
            PREG_SET_ORDER | PREG_UNMATCHED_AS_NULL
        );

        $parts = [];
        foreach ($found as $a) {
            $an = strtolower($a[1]);
            if (!preg_match('/^[a-z_:][a-z0-9_:.\-]*$/', $an) || strncmp($an, 'on', 2) === 0 || $an === 'srcdoc') {
                continue;
            }
            $raw = $a[2] ?? $a[3] ?? $a[4] ?? null;
            $val = (string)($raw ?? '');

            if (isset($urlAttrs[$an]) && !templateUrlIsSafe($val)) {
                continue;
            }
            if ($an === 'style' && !templateCssIsSafe($val)) {
                continue;
            }
            if ($name === 'meta' && $an === 'http-equiv' && strtolower(trim($val)) !== 'content-type') {
                continue;                      // refresh, set-cookie, content-security-policy, ...
            }
            $parts[] = $raw === null ? $an : $an . '="' . str_replace(['"', '<', '>'], ['&quot;', '&lt;', '&gt;'], $val) . '"';
        }

        $selfClose = preg_match('#/\s*$#', $m[2]) === 1;
        return '<' . $m[1] . ($parts ? ' ' . implode(' ', $parts) : '') . ($selfClose ? ' /' : '') . '>';
    }, $html);

    return $out === null ? '' : $out;
}

/**
 * Decodes HTML entities the way a browser does for attribute values: numeric references
 * (also control characters and without ";") and named references. Decoding slightly too
 * much is harmless here - the result is only inspected, never output.
 */
function templateDecodeEntities(string $value): string
{
    $out = preg_replace_callback(
        '/&(?:#([0-9]{1,10})|#[xX]([0-9a-fA-F]{1,8})|([A-Za-z][A-Za-z0-9]{1,31}));?/',
        function (array $m): string {
            if (isset($m[3]) && $m[3] !== '') {
                $d = html_entity_decode('&' . $m[3] . ';', ENT_QUOTES | ENT_HTML5, 'UTF-8');
                return $d === '&' . $m[3] . ';' ? $m[0] : $d;
            }
            $cp = (isset($m[2]) && $m[2] !== '') ? hexdec($m[2]) : (int)$m[1];
            if ($cp < 1 || $cp > 0x10FFFF || ($cp >= 0xD800 && $cp <= 0xDFFF)) {
                return "\u{FFFD}";
            }
            return (string)mb_chr((int)$cp, 'UTF-8');
        },
        $value
    );
    return $out ?? '';
}

/**
 * True if a URL attribute value is safe: relative, a fragment, a {{placeholder}} or one of the
 * schemes below. data: is only accepted for raster images.
 */
function templateUrlIsSafe(string $value): bool
{
    $v = templateDecodeEntities($value);
    // Browsers ignore control characters, spaces and a few invisible characters inside the scheme.
    $v = preg_replace('/[\x00-\x20\x7f-\x9f\x{00AD}\x{200B}-\x{200F}\x{2028}\x{2029}\x{FEFF}]+/u', '', $v);
    if ($v === null) {
        return false;                          // invalid UTF-8
    }
    if (preg_match('#^([a-z][a-z0-9+.\-]*):#i', $v, $m) !== 1) {
        return true;                           // relative URL, "#fragment", "{{PLACEHOLDER}}"
    }
    $scheme = strtolower($m[1]);
    if ($scheme === 'data') {
        return preg_match('#^data:image/(png|gif|jpe?g|webp|bmp)[;,]#i', $v) === 1;
    }
    return in_array($scheme, [
        'http', 'https', 'mailto', 'tel', 'sms', 'callto', 'cid', 'ftp', 'ftps', 'geo', 'skype', 'sip', 'sips',
        'facetime', 'facetime-audio', 'whatsapp', 'viber', 'tg', 'msteams', 'xmpp', 'webcal', 'maps',
    ], true);
}

/** CSS constructs that can run script or load code in (old) browsers. */
const TEMPLATE_CSS_BAD = '#expression\s*\(|(?:java|vb)script\s*:|behaviou?r\s*:|-moz-binding|@import#i';

/** True if the value of a style="" attribute is free of script-capable constructs. */
function templateCssIsSafe(string $value): bool
{
    $v = templateDecodeEntities($value);
    $v = preg_replace('#/\*.*?\*/#s', '', $v) ?? '';
    $v = str_replace('\\', '', $v);            // CSS escapes such as \6a avascript
    return preg_match(TEMPLATE_CSS_BAD, $v) !== 1;
}

/** Cleans the text of a <style> element. */
function sanitizeTemplateCss(string $css): string
{
    // Old-school "<!-- ... -->" wrappers are harmless for CSS; remove them, then every "<".
    $css = str_replace(['<!--', '-->', '<', "\0"], '', $css);
    $css = preg_replace('#@import\b[^;{}]*;?#i', '', $css) ?? '';
    $probe = preg_replace('#/\*.*?\*/#s', '', $css) ?? '';
    $probe = str_replace('\\', '', $probe);
    return preg_match(TEMPLATE_CSS_BAD, $probe) === 1 ? '' : $css;
}

// ---------------------------------------------------------------------
// 5. RATE LIMITING (database backed, cannot be bypassed by dropping cookies)
// ---------------------------------------------------------------------

function rateLimitKey(string $action, ?string $subject): string
{
    return hash('sha256', $action . '|' . ($subject ?? getClientIp()));
}

/**
 * True if the action is currently blocked (does not count a hit).
 */
function rateLimitIsBlocked(string $action, int $limit, int $window, ?string $subject = null): bool
{
    global $db;
    $stmt = $db->prepare('SELECT hits, window_start FROM rate_limits WHERE rl_key = ?');
    $stmt->bindValue(1, rateLimitKey($action, $subject), SQLITE3_TEXT);
    $row = $stmt->execute()->fetchArray(SQLITE3_ASSOC);
    if (!$row) {
        return false;
    }
    if (time() - (int)$row['window_start'] > $window) {
        return false;
    }
    return (int)$row['hits'] >= $limit;
}

/**
 * Registers one hit (e.g. a failed login) for the action.
 */
function rateLimitHit(string $action, int $window, ?string $subject = null): void
{
    global $db;
    $key = rateLimitKey($action, $subject);
    $now = time();
    $db->exec('BEGIN IMMEDIATE');
    try {
        $stmt = $db->prepare('SELECT hits, window_start FROM rate_limits WHERE rl_key = ?');
        $stmt->bindValue(1, $key, SQLITE3_TEXT);
        $row = $stmt->execute()->fetchArray(SQLITE3_ASSOC);

        if (!$row || $now - (int)$row['window_start'] > $window) {
            $up = $db->prepare('INSERT OR REPLACE INTO rate_limits (rl_key, hits, window_start) VALUES (?, 1, ?)');
            $up->bindValue(1, $key, SQLITE3_TEXT);
            $up->bindValue(2, $now, SQLITE3_INTEGER);
        } else {
            $up = $db->prepare('UPDATE rate_limits SET hits = hits + 1 WHERE rl_key = ?');
            $up->bindValue(1, $key, SQLITE3_TEXT);
        }
        $up->execute();
        $db->exec('COMMIT');
    } catch (Exception $e) {
        $db->exec('ROLLBACK');
        error_log('rateLimitHit failed: ' . $e->getMessage());
    }
}

function rateLimitReset(string $action, ?string $subject = null): void
{
    global $db;
    $stmt = $db->prepare('DELETE FROM rate_limits WHERE rl_key = ?');
    $stmt->bindValue(1, rateLimitKey($action, $subject), SQLITE3_TEXT);
    $stmt->execute();
}

/**
 * Check-and-count in one call: returns false when the limit is exceeded,
 * otherwise registers the hit and returns true.
 */
function checkRateLimit(string $action, int $limit = 5, int $timeframe = 300, ?string $subject = null): bool
{
    global $db;
    if (rateLimitIsBlocked($action, $limit, $timeframe, $subject)) {
        logSecurityEventToDB($db, 'RATE_LIMIT_EXCEEDED', null, 'Action: ' . $action . ', IP: ' . getClientIp());
        return false;
    }
    rateLimitHit($action, $timeframe, $subject);
    return true;
}

// ---------------------------------------------------------------------
// 6. AUDIT LOGGING & HOUSEKEEPING
// ---------------------------------------------------------------------

/**
 * Events an anonymous client can cause with every single request. They are
 * stored at most once per minute per address and event type, so a flood of
 * requests cannot fill the disk or push older entries out of the log.
 */
const SECURITY_EVENTS_THROTTLED = ['CSRF_FAILED', 'RATE_LIMIT_EXCEEDED', 'ACCOUNT_LOCKED'];

function logSecurityEventToDB($db, string $event_type, $user_id = null, string $details = ''): void
{
    $ua = cleanText($_SERVER['HTTP_USER_AGENT'] ?? 'Unknown', 255);
    try {
        if (in_array($event_type, SECURITY_EVENTS_THROTTLED, true)) {
            $chk = $db->prepare("SELECT 1 FROM security_events
                                  WHERE event_type = ? AND ip_address = ? AND created_at >= datetime('now', '-60 seconds') LIMIT 1");
            $chk->bindValue(1, $event_type, SQLITE3_TEXT);
            $chk->bindValue(2, getClientIp(), SQLITE3_TEXT);
            if ($chk->execute()->fetchArray(SQLITE3_NUM)) {
                return;
            }
        }
        $stmt = $db->prepare('INSERT INTO security_events (event_type, user_id, ip_address, user_agent, details) VALUES (?, ?, ?, ?, ?)');
        $stmt->bindValue(1, $event_type, SQLITE3_TEXT);
        $stmt->bindValue(2, $user_id, $user_id === null ? SQLITE3_NULL : SQLITE3_INTEGER);
        $stmt->bindValue(3, getClientIp(), SQLITE3_TEXT);
        $stmt->bindValue(4, $ua, SQLITE3_TEXT);
        $stmt->bindValue(5, cleanText($details, 1000), SQLITE3_TEXT);
        $stmt->execute();
    } catch (Exception $e) {
        error_log('Audit log error: ' . $e->getMessage());
    }
}

/**
 * Writes one row to the mail log (used by the signature rollout).
 */
function logMail($db, $signatureId, string $recipient, string $status, string $message): void
{
    try {
        $stmt = $db->prepare('INSERT INTO mail_logs (signature_id, recipient, status, message) VALUES (?, ?, ?, ?)');
        $stmt->bindValue(1, $signatureId, $signatureId === null ? SQLITE3_NULL : SQLITE3_INTEGER);
        $stmt->bindValue(2, cleanText($recipient, 254), SQLITE3_TEXT);
        $stmt->bindValue(3, $status, SQLITE3_TEXT);
        $stmt->bindValue(4, cleanText($message, 1000), SQLITE3_TEXT);
        $stmt->execute();
    } catch (Exception $e) {
        error_log('Mail log error: ' . $e->getMessage());
    }
}

/**
 * Deletes log rows older than LOG_RETENTION_DAYS and stale rate-limit rows.
 * Cheap; runs on roughly 1 % of logins.
 */
function pruneOldLogs($db): void
{
    $days = max(7, (int)LOG_RETENTION_DAYS);
    foreach ([
        ['login_attempts', 'attempted_at'],
        ['security_events', 'created_at'],
        ['mail_logs', 'created_at'],
    ] as [$table, $column]) {
        $stmt = $db->prepare("DELETE FROM $table WHERE $column < datetime('now', ?)");
        $stmt->bindValue(1, '-' . $days . ' days', SQLITE3_TEXT);
        $stmt->execute();
    }
    $stmt = $db->prepare('DELETE FROM rate_limits WHERE window_start < ?');
    $stmt->bindValue(1, time() - 86400, SQLITE3_INTEGER);
    $stmt->execute();

    pruneDeviceStatus($db);
    pruneApiLog($db);
    pruneImageCache($db);

    // Remove abandoned temporary files (LDAP previews etc.) older than 2 hours.
    foreach (glob(TMP_DIR . '/*.json') ?: [] as $file) {
        if (is_file($file) && filemtime($file) < time() - 7200) {
            @unlink($file);
        }
    }
}

// ---------------------------------------------------------------------
// 9. SYSTEM HEALTH (Admin -> System Configuration)
// ---------------------------------------------------------------------

/**
 * Runs read-only checks of the installation.
 *
 * @return array<int, array{label: string, status: string, detail: string}> status: ok | warn | fail
 */
function systemHealthChecks(): array
{
    global $db;
    $rows = [];
    $add = function (string $label, string $status, string $detail = '') use (&$rows) {
        $rows[] = ['label' => $label, 'status' => $status, 'detail' => $detail];
    };

    // 8.0+ is supported; 7.4 still runs but no longer gets security fixes.
    $add(t('PHP version'), version_compare(PHP_VERSION, '8.0.0', '>=') ? 'ok' : (version_compare(PHP_VERSION, '7.4.0', '>=') ? 'warn' : 'fail'), PHP_VERSION);
    foreach (['sqlite3' => true, 'mbstring' => true, 'zip' => true, 'json' => true, 'ldap' => false] as $ext => $required) {
        $loaded = extension_loaded($ext);
        $add(t('PHP extension: {name}', ['name' => $ext]), $loaded ? 'ok' : ($required ? 'fail' : 'warn'),
            $loaded ? t('loaded') : ($required ? t('missing') : t('missing (optional, needed for the LDAP import)')));
    }
    $add(t('PHP extension: {name}', ['name' => 'curl']), extension_loaded('curl') ? 'ok' : 'warn',
        extension_loaded('curl') ? t('loaded') : t('missing (optional, needed to embed images from other hosts)'));
    $add(t('PHP extension: {name}', ['name' => 'dom']), notesDxlAvailable() ? 'ok' : 'warn',
        notesDxlAvailable() ? t('loaded') : t('missing (optional, needed for HCL Notes signatures)'));
    $add(t('Password encryption'), function_exists('sodium_crypto_secretbox') ? 'ok' : (extension_loaded('openssl') ? 'ok' : 'fail'),
        function_exists('sodium_crypto_secretbox') ? 'libsodium' : 'OpenSSL AES-256-GCM');

    $add(t('Data directory writable'), is_writable(BASE_DIR) ? 'ok' : 'fail', BASE_DIR);
    $insideWebRoot = strpos((string)realpath(BASE_DIR), (string)realpath(APP_ROOT)) === 0;
    $add(t('Data directory outside the web root'), $insideWebRoot ? 'warn' : 'ok',
        $insideWebRoot ? t('Inside the web root: only the .htaccess protects it. Move it out or set SUBSIG_DATA_DIR.') : t('yes'));

    if (is_file(SECRET_KEY_FILE)) {
        $perms = substr(sprintf('%o', fileperms(SECRET_KEY_FILE)), -4);
        $add(t('Secret key file'), ($perms === '0600' || $perms === '0400') ? 'ok' : 'warn',
            t('present, mode {mode}. Back it up together with the database.', ['mode' => $perms]));
    } else {
        $add(t('Secret key file'), 'warn', t('not created yet (created when the first password is encrypted)'));
    }

    $add(t('HTTPS'), isHttpsRequest() ? 'ok' : 'warn', isHttpsRequest() ? t('active') : t('This request is not HTTPS. Use HTTPS in production.'));
    $add(t('HTTPS enforced'), FORCE_HTTPS ? 'ok' : 'warn',
        FORCE_HTTPS ? t('yes (FORCE_HTTPS)') : t('no - set FORCE_HTTPS in private_data/config.local.php to redirect HTTP to HTTPS'));
    $add(t('API over plain HTTP'), API_ALLOW_HTTP ? 'warn' : 'ok',
        API_ALLOW_HTTP ? t('allowed (API_ALLOW_HTTP) - tokens can be read on the network. For tests only.') : t('blocked'));
    if ($db instanceof SQLite3) {
        $add(t('Self-registration'), registrationAllowed($db) ? 'warn' : 'ok',
            registrationAllowed($db) ? t('on - anyone who can open the login page can create an account') : t('off'));
        // A mail server login over a connection without encryption can be read on the network.
        if (getSetting($db, 'smtp_host', '') !== '' && getSetting($db, 'smtp_auth', '1') === '1') {
            $plain = getSetting($db, 'smtp_secure', 'tls') === 'none';
            $add(t('SMTP login'), $plain ? 'warn' : 'ok', $plain
                ? t('unencrypted - the mail server password is sent in plain text. Choose TLS or SSL.')
                : t('encrypted ({method})', ['method' => strtoupper(getSetting($db, 'smtp_secure', 'tls'))]));
        }
        // Gmail connector: the only outside service SubSignature may contact, and only when on.
        $gmailOn = getSetting($db, 'gmail_enabled', '0') === '1';
        $add(t('Gmail'), 'ok', $gmailOn
            ? t('On') . ' (' . implode(', ', preg_split('/\s+/', trim(getSetting($db, 'gmail_domains', ''))) ?: []) . ')'
            : t('off'));
        // Scheduled LDAP import (2.1): warns when a run failed, was blocked by
        // the safety brake or did not happen for a long time (cron job missing).
        // Email addresses (2.1.1): duplicates and signatures of users with
        // another person's address (from before the own-address rule).
        $addr = addressHealthCounts($db);
        if ($addr['duplicates'] === 0) {
            $add(t('Duplicate email addresses'), 'ok', t('none'));
        } else {
            $add(t('Duplicate email addresses'), addressDuplicatePolicy($db) === ADDRESS_POLICY_WARN ? 'ok' : 'warn',
                t('{count} addresses are used by more than one active signature (filter "Duplicate addresses" in All Signatures).', ['count' => $addr['duplicates']]));
        }
        if ($addr['foreign'] === 0) {
            $add(t('Signatures with another person\'s address'), 'ok', t('none'));
        } else {
            $add(t('Signatures with another person\'s address'), 'warn',
                t('{count} active signatures of users use an address that is not their own (filter "Another person\'s address" in All Signatures). Please check them.', ['count' => $addr['foreign']]));
        }
        require_once __DIR__ . '/ldap_schedule.php';
        [$ldapStatus, $ldapDetail] = LdapSchedule::health($db, time());
        $add(t('Scheduled LDAP import'), $ldapStatus, $ldapDetail);
    }
    $add(t('Installer removed'), is_file(APP_ROOT . '/install.php') ? 'warn' : 'ok',
        is_file(APP_ROOT . '/install.php') ? t('install.php is still present. It locks itself, but you can delete it.') : t('yes'));
    $add(t('Templates directory writable'), is_writable(TEMPLATES_DIR) ? 'ok' : 'warn', TEMPLATES_DIR);

    if ($db instanceof SQLite3) {
        $add(t('Database schema'), 'ok', 'v' . (int)$db->querySingle('PRAGMA user_version') . ', ' . round((is_file(DB_PATH) ? filesize(DB_PATH) : 0) / 1024) . ' KB');
    }
    $add(t('Languages'), 'ok', implode(', ', array_keys(availableLanguages())));
    $add(t('Application version'), 'ok', APP_VERSION);

    return $rows;
}


// ---------------------------------------------------------------------
// 9. SIGNATURE TAGS (labels for the signature overview)
// ---------------------------------------------------------------------

const MAX_SIGNATURE_TAGS = 100;

/**
 * Colour keys a tag may use. The key is mapped to a CSS class, so no free
 * text ever reaches a style attribute.
 */
function signatureTagColors(): array
{
    return ['blue', 'green', 'amber', 'red', 'purple', 'teal', 'pink', 'gray'];
}

function signatureTagColorLabel(string $color): string
{
    switch ($color) {
        case 'blue':   return t('Blue');
        case 'green':  return t('Green');
        case 'amber':  return t('Amber');
        case 'red':    return t('Red');
        case 'purple': return t('Purple');
        case 'teal':   return t('Teal');
        case 'pink':   return t('Pink');
        default:       return t('Gray');
    }
}

function normalizeTagColor($color): string
{
    return in_array($color, signatureTagColors(), true) ? $color : 'gray';
}

/**
 * API token permissions: machine value => human label. "signatures:read" lets
 * the agent fetch signature content; "status:write" lets it report back
 * whether it applied a signature (and nothing else - it cannot change any
 * signature's content). Both can be granted to the same token.
 */
function apiScopeLabels(): array
{
    return [
        'signatures:read' => t('Read signatures'),
        'status:write'    => t('Report sync status'),
    ];
}

/** Human-readable scope list for display (e.g. "Read signatures, Report sync status"). */
function apiScopeDisplay(string $scope): string
{
    $labels = apiScopeLabels();
    $parts = [];
    foreach (explode(',', $scope) as $s) {
        $s = trim($s);
        if ($s !== '') {
            $parts[] = $labels[$s] ?? $s;
        }
    }
    return implode(', ', $parts);
}

/**
 * Upper bound of device rows kept per signature (see POST /api/v1/status).
 * A status token could otherwise invent unlimited device ids.
 */
const STATUS_MAX_DEVICES_PER_SIGNATURE = 25;

/**
 * Admin setting "status_device_retention_days" (1-365, default 30): devices
 * that have not reported for longer are no longer counted and get pruned.
 */
function statusDeviceRetentionDays(SQLite3 $db): int
{
    $days = (int)getSetting($db, 'status_device_retention_days', '30');
    return ($days >= 1 && $days <= 365) ? $days : 30;
}

/**
 * Deletes device status rows that are older than the retention window.
 */
function pruneDeviceStatus(SQLite3 $db): void
{
    try {
        $stmt = $db->prepare("DELETE FROM signature_device_status WHERE synced_at < datetime('now', ?)");
        $stmt->bindValue(1, '-' . statusDeviceRetentionDays($db) . ' days', SQLITE3_TEXT);
        $stmt->execute();
    } catch (Exception $e) {
        error_log('Pruning device status failed: ' . $e->getMessage());
    }
}

/**
 * State of ONE device for one signature:
 *
 *   current  - reported "ok" for the latest version, within the freshness window
 *   outdated - applied an older version (the signature, its template or the
 *              company settings changed since) - waits for the next agent run
 *   stale    - latest version, but no report within the freshness window
 *   warn     - latest version applied, but the agent reported a warning
 *   error    - the agent reported an error applying it
 *
 * $currentSha is signatureHtmlSha256() of the signature as it is now.
 * Rows without html_sha256 (agents before 1.7.0) fall back to comparing the
 * signature's updated_at with the report time; template changes are not
 * visible to that fallback.
 * synced_at is always server-generated (UTC); client times are never used.
 */
function classifyDeviceSync(array $row, string $currentSha, ?string $sigUpdatedAt, int $freshnessHours): string
{
    $status = (string)($row['status'] ?? '');
    if ($status === 'error') {
        return 'error';
    }
    $syncedTs = strtotime((string)$row['synced_at'] . ' UTC');
    $applied = (string)($row['html_sha256'] ?? '');
    if ($applied !== '') {
        if (!hash_equals($currentSha, $applied)) {
            return 'outdated';
        }
    } elseif ($sigUpdatedAt !== null && $sigUpdatedAt !== '') {
        $updTs = strtotime($sigUpdatedAt . ' UTC');
        if ($updTs !== false && $syncedTs !== false && $updTs > $syncedTs) {
            return 'outdated';
        }
    }
    if ($status === 'warn') {
        return 'warn';
    }
    if ($syncedTs === false || (time() - $syncedTs) > max(1, $freshnessHours) * 3600) {
        return 'stale';
    }
    return 'current';
}

/**
 * Display label of a device state (see classifyDeviceSync()).
 */
function deviceSyncLabel(string $state): string
{
    switch ($state) {
        case 'current':  return t('Up to date');
        case 'outdated': return t('Out of date');
        case 'stale':    return t('No recent sync');
        case 'warn':     return t('Synced with warning');
        default:         return t('Sync error');
    }
}

/**
 * Sums up all device reports of one signature into the badge shown in All
 * Signatures:
 *
 *   grey   - no device has reported this signature (within the retention window)
 *   green  - every device has the latest version and reported recently
 *   yellow - at least one device is out of date, silent or reported a warning
 *            (a device with a warning but the latest version still counts as
 *            up to date in "2/3 up to date")
 *   red    - at least one device reported an error
 *
 * With one device the label names its state ("Out of date"); with several
 * it counts them ("2/3 up to date"). 'devices' lists every device for the
 * tooltip, most recent report first.
 *
 * @param array $deviceRows rows of signature_device_status for this signature
 */
function summarizeSyncStatus(array $deviceRows, string $currentSha, ?string $sigUpdatedAt, int $freshnessHours): array
{
    if (!$deviceRows) {
        return ['level' => 'grey', 'label' => t('Never synced'), 'current' => 0, 'total' => 0, 'devices' => []];
    }
    usort($deviceRows, function ($a, $b) {
        return strcmp((string)$b['synced_at'], (string)$a['synced_at']);
    });

    $devices = [];
    $current = 0;      // devices that have the latest version (incl. those with a warning)
    $hasError = false;
    $hasWarn = false;
    foreach ($deviceRows as $row) {
        $state = classifyDeviceSync($row, $currentSha, $sigUpdatedAt, $freshnessHours);
        $current += ($state === 'current' || $state === 'warn') ? 1 : 0;
        $hasError = $hasError || $state === 'error';
        $hasWarn = $hasWarn || $state === 'warn';
        $devices[] = [
            'device_id'     => (string)$row['device_id'],
            'state'         => $state,
            'label'         => deviceSyncLabel($state),
            'synced_at'     => (string)$row['synced_at'],
            'message'       => (string)($row['message'] ?? ''),
            'agent_version' => (string)($row['agent_version'] ?? ''),
        ];
    }
    $total = count($devices);

    if ($hasError) {
        $level = 'red';
    } elseif ($current === $total && !$hasWarn) {
        $level = 'green';
    } else {
        $level = 'yellow';
    }
    $label = ($total === 1)
        ? $devices[0]['label']
        : t('{current}/{total} up to date', ['current' => $current, 'total' => $total]);

    return ['level' => $level, 'label' => $label, 'current' => $current, 'total' => $total, 'devices' => $devices];
}

/**
 * Validates a tag name; returns the cleaned name or '' if it is not allowed.
 * Letters, digits, spaces and a few separators, 1-32 characters.
 */
function normalizeTagName($name): string
{
    $name = cleanText($name, 64);
    if (mb_strlen($name, 'UTF-8') > 32) {
        return '';
    }
    return preg_match('/^[\p{L}\p{N}][\p{L}\p{N} ._\-\/&]*$/u', $name) === 1 ? $name : '';
}

// ---------------------------------------------------------------------
// API REQUEST LOG (System Logs -> API Requests)
// ---------------------------------------------------------------------

/** Upper bound of stored API log rows; the oldest are removed beyond it. */
const API_LOG_MAX_ROWS = 200000;

/**
 * What the API log records: "all" requests, only "errors" (HTTP status
 * 400 and above) or nothing ("off"). Setting under Admin -> Configuration.
 */
function apiLogMode(SQLite3 $db): string
{
    $mode = getSetting($db, 'api_log_mode', 'all');
    return in_array($mode, ['all', 'errors', 'off'], true) ? $mode : 'all';
}

/**
 * Days an API log row is kept (1-365, default 30).
 */
function apiLogRetentionDays(SQLite3 $db): int
{
    $days = (int)getSetting($db, 'api_log_retention_days', '30');
    return ($days >= 1 && $days <= 365) ? $days : 30;
}

/**
 * Writes one API request to the log. Best effort: never throws and never
 * stores the token itself.
 *
 * $entry: token_id, token_label, method, endpoint, http_status, result,
 * items, device_id, client, duration_ms.
 */
function logApiRequest(SQLite3 $db, array $entry): void
{
    try {
        $status = (int)($entry['http_status'] ?? 0);
        $mode = apiLogMode($db);
        if ($mode === 'off' || ($mode === 'errors' && $status < 400)) {
            return;
        }
        $ip = getClientIp();
        $result = cleanText((string)($entry['result'] ?? ''), 40);
        $tokenId = $entry['token_id'] ?? null;

        // A blocked or throttled client may keep sending requests, and requests
        // refused before a token was checked (unknown endpoint, plain HTTP,
        // wrong method) cost an attacker nothing: record such refusals at most
        // once per minute per address and reason, so the log cannot be flooded
        // and real entries are not pushed out by API_LOG_MAX_ROWS.
        if ($status === 429 || ($tokenId === null && $status >= 400 && $status !== 401)) {
            $chk = $db->prepare("SELECT 1 FROM api_request_log
                                  WHERE created_at >= datetime('now', '-60 seconds')
                                    AND ip_address = ? AND result = ? LIMIT 1");
            $chk->bindValue(1, $ip, SQLITE3_TEXT);
            $chk->bindValue(2, $result, SQLITE3_TEXT);
            if ($chk->execute()->fetchArray(SQLITE3_NUM)) {
                return;
            }
        }

        $items = $entry['items'] ?? null;
        $stmt = $db->prepare('INSERT INTO api_request_log
            (token_id, token_label, method, endpoint, http_status, result, items, device_id, client, ip_address, duration_ms)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)');
        $stmt->bindValue(1, $tokenId, $tokenId === null ? SQLITE3_NULL : SQLITE3_INTEGER);
        $stmt->bindValue(2, cleanText((string)($entry['token_label'] ?? ''), 100), SQLITE3_TEXT);
        $stmt->bindValue(3, cleanText((string)($entry['method'] ?? ''), 10), SQLITE3_TEXT);
        $stmt->bindValue(4, cleanText((string)($entry['endpoint'] ?? ''), 255), SQLITE3_TEXT);
        $stmt->bindValue(5, $status, SQLITE3_INTEGER);
        $stmt->bindValue(6, $result, SQLITE3_TEXT);
        $stmt->bindValue(7, $items, $items === null ? SQLITE3_NULL : SQLITE3_INTEGER);
        $stmt->bindValue(8, cleanText((string)($entry['device_id'] ?? ''), 80), SQLITE3_TEXT);
        $stmt->bindValue(9, cleanText((string)($entry['client'] ?? ''), 120), SQLITE3_TEXT);
        $stmt->bindValue(10, $ip, SQLITE3_TEXT);
        $stmt->bindValue(11, max(0, (int)($entry['duration_ms'] ?? 0)), SQLITE3_INTEGER);
        $stmt->execute();

        // Keep the tables bounded without a cron job (about 1 % of requests).
        if (random_int(1, 100) === 1) {
            pruneApiLog($db);
            pruneImageCache($db);
        }
    } catch (Throwable $e) {
        error_log('API log error: ' . $e->getMessage());
    }
}

/**
 * Deletes API log rows older than the retention window and keeps at most
 * API_LOG_MAX_ROWS rows.
 */
function pruneApiLog(SQLite3 $db): void
{
    try {
        $stmt = $db->prepare("DELETE FROM api_request_log WHERE created_at < datetime('now', ?)");
        $stmt->bindValue(1, '-' . apiLogRetentionDays($db) . ' days', SQLITE3_TEXT);
        $stmt->execute();
        $maxId = (int)$db->querySingle('SELECT MAX(id) FROM api_request_log');
        if ($maxId > API_LOG_MAX_ROWS) {
            $db->exec('DELETE FROM api_request_log WHERE id <= ' . ($maxId - API_LOG_MAX_ROWS));
        }
    } catch (Exception $e) {
        error_log('Pruning the API log failed: ' . $e->getMessage());
    }
}

/**
 * Human-readable, translated description of an API log result code.
 */
function apiResultLabel(string $result): string
{
    $labels = [
        'ok'                 => t('OK'),
        'token_missing'      => t('No token sent'),
        'token_unknown'      => t('Unknown token'),
        'token_revoked'      => t('Token revoked'),
        'token_expired'      => t('Token expired'),
        'forbidden'          => t('Missing permission'),
        'rate_limited'       => t('Rate limit reached'),
        'too_many_attempts'  => t('Blocked: too many invalid tokens'),
        'https_required'     => t('HTTPS required'),
        'bad_request'        => t('Invalid request'),
        'not_found'          => t('Not found'),
        'method_not_allowed' => t('Method not allowed'),
        'payload_too_large'  => t('Request too large'),
        'internal_error'     => t('Server error'),
    ];
    return $labels[$result] ?? $result;
}
