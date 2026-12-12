<?php
/**
 * api_tokens.php - API tokens for the signature API (api/v1/), managed on
 * admin_api.php. Administrators and technicians only; the page calls
 * requireStaff() itself.
 *
 * A token is "ssg_" + 64 hex characters (256 random bits). Only its SHA-256
 * hash and the first 10 characters (to recognise it in the list) are stored;
 * the clear text is shown exactly once, right after it was created. A fast
 * hash is enough here: with 256 random bits there is nothing to guess.
 */

if (!defined('SUBSIG_BOOTSTRAPPED')) {
    http_response_code(404);
    exit;
}

/** Expiry choices in days, in the order of the select box; 0 = never. */
const API_TOKEN_EXPIRY_DAYS = [30, 90, 365, 0];
const API_TOKEN_DEFAULT_DAYS = 90;
const API_TOKEN_LABEL_MAX = 80;
const API_TOKEN_PREFIX_LENGTH = 10;

/** Labels of the expiry choices (days => text). */
function apiTokenExpiryLabels(): array
{
    return [30 => t('in 30 days'), 90 => t('in 90 days'), 365 => t('in 1 year'), 0 => t('never')];
}

/**
 * Creates a token and returns its clear text (the only time it exists).
 * The caller has checked label, expiry and scopes (apiTokenInputError).
 */
function apiTokenCreate(SQLite3 $db, string $label, int $days, array $scopes, int $createdBy): string
{
    $token = 'ssg_' . bin2hex(random_bytes(32));
    $stmt = $db->prepare('INSERT INTO api_tokens (label, token_hash, token_prefix, scope, created_by, expires_at) VALUES (?, ?, ?, ?, ?, ?)');
    $stmt->bindValue(1, $label, SQLITE3_TEXT);
    $stmt->bindValue(2, hash('sha256', $token), SQLITE3_TEXT);
    $stmt->bindValue(3, substr($token, 0, API_TOKEN_PREFIX_LENGTH), SQLITE3_TEXT);
    $stmt->bindValue(4, implode(',', $scopes), SQLITE3_TEXT);
    $stmt->bindValue(5, $createdBy, SQLITE3_INTEGER);
    if ($days > 0) {
        $stmt->bindValue(6, gmdate('Y-m-d H:i:s', time() + $days * 86400), SQLITE3_TEXT);
    } else {
        $stmt->bindValue(6, null, SQLITE3_NULL);
    }
    $stmt->execute();
    return $token;
}

/** Known scopes of the submitted list, in the order of apiScopeLabels(). */
function apiTokenScopes($raw): array
{
    $raw = is_array($raw) ? array_filter($raw, 'is_string') : [];
    return array_values(array_intersect(array_keys(apiScopeLabels()), $raw));
}

/** Error text for the create form, or '' when the input is fine. */
function apiTokenInputError(string $label, int $days, array $scopes): string
{
    if ($label === '') {
        return t('Please enter a label (for example the machine or deployment name).');
    }
    if (!in_array($days, API_TOKEN_EXPIRY_DAYS, true)) {
        return t('Invalid expiry.');
    }
    if (!$scopes) {
        return t('Please choose at least one permission.');
    }
    return '';
}

/**
 * State of a token row: revoked, expired or active - the same rules the API
 * applies (api/v1/index.php). Times are stored in UTC.
 */
function apiTokenState(array $row, ?int $now = null): string
{
    if (!empty($row['revoked_at'])) {
        return 'revoked';
    }
    $expires = (string)($row['expires_at'] ?? '');
    if ($expires !== '' && strtotime($expires . ' UTC') <= ($now ?? time())) {
        return 'expired';
    }
    return 'active';
}

/** "2026-12-01 10:00" - a stored UTC time without the seconds, for the list. */
function apiTokenTime($value): string
{
    return substr((string)$value, 0, 16);
}

/** All tokens, newest first - never the hash. */
function apiTokenList(SQLite3 $db): array
{
    $tokens = [];
    $res = $db->query('SELECT id, label, token_prefix, scope, created_at, expires_at, last_used_at, last_used_ip, revoked_at FROM api_tokens ORDER BY id DESC');
    while ($row = $res->fetchArray(SQLITE3_ASSOC)) {
        $row['state'] = apiTokenState($row);
        $row['scopes'] = array_values(array_filter(array_map('trim', explode(',', (string)$row['scope'])), 'strlen'));
        $tokens[] = $row;
    }
    return $tokens;
}

/** Revokes or deletes a token; false when nothing changed. */
function apiTokenRemove(SQLite3 $db, int $id, bool $deleteRow): bool
{
    $stmt = $deleteRow
        ? $db->prepare('DELETE FROM api_tokens WHERE id = ?')
        : $db->prepare('UPDATE api_tokens SET revoked_at = CURRENT_TIMESTAMP WHERE id = ? AND revoked_at IS NULL');
    $stmt->bindValue(1, $id, SQLITE3_INTEGER);
    $stmt->execute();
    return $db->changes() > 0;
}

/**
 * Address of the API as the administrator reached this page. The host header
 * is only used when it looks like a host name, so it cannot inject markup.
 */
function apiBaseUrl(): string
{
    $host = (string)($_SERVER['HTTP_HOST'] ?? '');
    if (!preg_match('/^[A-Za-z0-9.\-:\[\]]{1,255}$/', $host)) {
        $host = 'your-server';
    }
    $basePath = rtrim(str_replace('\\', '/', dirname((string)($_SERVER['SCRIPT_NAME'] ?? '/'))), '/');
    return (isHttpsRequest() ? 'https' : 'http') . '://' . $host . $basePath . '/api/v1/';
}
