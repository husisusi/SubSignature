<?php
/**
 * system_admin.php - helpers of the System section (users, registration,
 * settings, logs). Administrators only, except for the registration rules
 * that register.php also applies to public sign-ups.
 */

if (!defined('SUBSIG_BOOTSTRAPPED')) {
    http_response_code(404);
    exit;
}

const LOG_ROW_LIMITS = [10, 25, 50, 100, 250, 500];
const LOG_ROW_DEFAULT = 50;
const LOG_TABS = ['security', 'email', 'login', 'api'];

/**
 * A time stored by SQLite (UTC, "2026-12-01 10:00:00") in the server's time
 * zone; '' for an empty value. Unreadable values are shown as they are.
 */
function storedTime($utc, string $format = 'Y-m-d H:i'): string
{
    $utc = trim((string)$utc);
    if ($utc === '') {
        return '';
    }
    $ts = strtotime($utc . ' UTC');
    return $ts === false ? $utc : date($format, $ts);
}

// ---------------------------------------------------------------------
// Users
// ---------------------------------------------------------------------

/** All accounts, newest first, with the number of their signatures. */
function systemUserList(SQLite3 $db): array
{
    $res = $db->query("SELECT u.id, u.username, u.email, u.full_name, u.role, u.is_active, u.created_at, u.last_login,
                              COALESCE(u.auth_source, 'local') AS auth_source,
                              (SELECT COUNT(*) FROM user_signatures s WHERE s.user_id = u.id) AS signatures
                         FROM users u ORDER BY u.created_at DESC, u.id DESC");
    $users = [];
    while ($row = $res->fetchArray(SQLITE3_ASSOC)) {
        $row['id'] = (int)$row['id'];
        $row['is_active'] = (int)$row['is_active'];
        $row['signatures'] = (int)$row['signatures'];
        $users[] = $row;
    }
    return $users;
}

/** Numbers for the tiles above the list. */
function systemUserStats(array $users): array
{
    $stats = ['total' => count($users), 'active' => 0, 'admins' => 0, 'technicians' => 0, 'inactive' => 0];
    foreach ($users as $u) {
        $stats[$u['is_active'] ? 'active' : 'inactive']++;
        if ($u['role'] === ROLE_ADMIN) {
            $stats['admins']++;
        } elseif ($u['role'] === ROLE_TECHNICIAN) {
            $stats['technicians']++;
        }
    }
    return $stats;
}

/**
 * Carries out an action of the user list on another account. Returns
 * [type, message] for the flash message. The administrator's own account is
 * never changed here (no lock-out, and the own password needs the current one
 * on the password page). Removing administrator power is only possible while
 * another active administrator remains - checked inside the SQL statement, so
 * it holds even when two administrators act at the same moment.
 */
function systemUserAction(SQLite3 $db, int $selfId, string $action, int $targetId, array $post): array
{
    $stmt = $db->prepare('SELECT username, role FROM users WHERE id = ?');
    $stmt->bindValue(1, $targetId, SQLITE3_INTEGER);
    $target = $stmt->execute()->fetchArray(SQLITE3_ASSOC);
    if (!$target) {
        return ['error', t('User not found.')];
    }
    if ($targetId === $selfId) {
        return ['error', t('You cannot change your own account here.')];
    }
    $name = (string)$target['username'];

    if ($action === 'reset_password') {
        $password = is_string($post['new_password'] ?? null) ? $post['new_password'] : '';
        $policy = validatePasswordPolicy($password);
        if ($policy) {
            return ['error', t('Password too weak: {details}.', ['details' => implode('; ', $policy)])];
        }
        $stmt = $db->prepare('UPDATE users SET password_hash = ?, failed_login_attempts = 0, account_locked_until = NULL WHERE id = ?');
        $stmt->bindValue(1, password_hash($password, PASSWORD_DEFAULT), SQLITE3_TEXT);
        $stmt->bindValue(2, $targetId, SQLITE3_INTEGER);
        $stmt->execute();
        // Existing sessions of that user end on their next request (password fingerprint).
        logSecurityEventToDB($db, 'ADMIN_PASSWORD_RESET', $selfId, 'Target: ' . $name);
        return ['success', t('Password successfully reset for user {user}.', ['user' => $name])];
    }

    $keepAdmin = "(role != 'admin' OR (SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1 AND id != :id) > 0)";
    $newRole = null;
    switch ($action) {
        case 'activate':
            $sql = 'UPDATE users SET is_active = 1 WHERE id = :id';
            break;
        case 'deactivate':
            $sql = 'UPDATE users SET is_active = 0 WHERE id = :id AND ' . $keepAdmin;
            break;
        case 'set_role':
            $newRole = is_string($post['role'] ?? null) ? $post['role'] : '';
            if (!isValidRole($newRole)) {
                return ['error', t('Invalid role.')];
            }
            if ($newRole === $target['role']) {
                return ['success', t('Action completed for user {user}.', ['user' => $name])];
            }
            $sql = $newRole === ROLE_ADMIN
                ? 'UPDATE users SET role = :role WHERE id = :id'
                : 'UPDATE users SET role = :role WHERE id = :id AND ' . $keepAdmin;
            break;
        case 'delete':
            // The user's signatures and settings go with the account (foreign keys).
            $sql = 'DELETE FROM users WHERE id = :id AND ' . $keepAdmin;
            break;
        default:
            return ['', ''];
    }

    $stmt = $db->prepare($sql);
    $stmt->bindValue(':id', $targetId, SQLITE3_INTEGER);
    if ($newRole !== null) {
        $stmt->bindValue(':role', $newRole, SQLITE3_TEXT);
    }
    $stmt->execute();
    if ($db->changes() < 1) {
        return ['error', t('At least one active administrator must remain.')];
    }
    if ($action === 'set_role') {
        logSecurityEventToDB($db, 'ADMIN_ROLE_CHANGED', $selfId, 'Target: ' . $name . ' (' . $target['role'] . ' -> ' . $newRole . ')');
    } else {
        logSecurityEventToDB($db, 'ADMIN_USER_' . strtoupper($action), $selfId, 'Target: ' . $name);
    }
    return ['success', t('Action completed for user {user}.', ['user' => $name])];
}

// ---------------------------------------------------------------------
// Logs
// ---------------------------------------------------------------------

/**
 * How serious a security event is: danger (failed or refused), warning
 * (limits), success (sign-in) or info. The same rule colours the list and
 * counts the "Security alerts" tile.
 */
function securityEventLevel(string $type): string
{
    foreach (['FAILED', 'LOCKED', 'UNAUTHORIZED', 'DENIED'] as $word) {
        if (strpos($type, $word) !== false) {
            return 'danger';
        }
    }
    if (strpos($type, 'RATE_LIMIT') !== false) {
        return 'warning';
    }
    return strpos($type, 'SUCCESS') !== false ? 'success' : 'info';
}

/** Security events of the last 24 hours that are a danger or a warning. */
function securityAlertCount(SQLite3 $db): int
{
    $res = $db->query("SELECT event_type, COUNT(*) AS n FROM security_events WHERE created_at > datetime('now', '-1 day') GROUP BY event_type");
    $count = 0;
    while ($row = $res->fetchArray(SQLITE3_ASSOC)) {
        if (in_array(securityEventLevel((string)$row['event_type']), ['danger', 'warning'], true)) {
            $count += (int)$row['n'];
        }
    }
    return $count;
}

/** The tiles of the log page (last 24 hours). */
function systemLogStats(SQLite3 $db): array
{
    $day = "datetime('now', '-1 day')";
    return [
        'security_alerts' => securityAlertCount($db),
        'failed_logins'   => (int)$db->querySingle("SELECT COUNT(*) FROM login_attempts WHERE successful = 0 AND attempted_at > $day"),
        'mails_sent'      => (int)$db->querySingle("SELECT COUNT(*) FROM mail_logs WHERE status = 'success' AND created_at > $day"),
        'mails_failed'    => (int)$db->querySingle("SELECT COUNT(*) FROM mail_logs WHERE status = 'error' AND created_at > $day"),
        'api_requests'    => (int)$db->querySingle("SELECT COUNT(*) FROM api_request_log WHERE created_at > $day"),
        'api_errors'      => (int)$db->querySingle("SELECT COUNT(*) FROM api_request_log WHERE http_status >= 400 AND created_at > $day"),
    ];
}

/** Rows of a query as a list. */
function systemRows(SQLite3Result $res): array
{
    $rows = [];
    while ($row = $res->fetchArray(SQLITE3_ASSOC)) {
        $rows[] = $row;
    }
    return $rows;
}

/** The newest entries of the four lists. $limit must come from LOG_ROW_LIMITS. */
function systemLogLists(SQLite3 $db, int $limit, bool $apiErrorsOnly): array
{
    $limit = in_array($limit, LOG_ROW_LIMITS, true) ? $limit : LOG_ROW_DEFAULT;
    return [
        'security' => systemRows($db->query('SELECT s.*, u.username AS real_username FROM security_events s
                                             LEFT JOIN users u ON s.user_id = u.id ORDER BY s.created_at DESC, s.id DESC LIMIT ' . $limit)),
        'email'    => systemRows($db->query('SELECT * FROM mail_logs ORDER BY created_at DESC, id DESC LIMIT ' . $limit)),
        'login'    => systemRows($db->query('SELECT * FROM login_attempts ORDER BY attempted_at DESC, id DESC LIMIT ' . $limit)),
        'api'      => systemRows($db->query('SELECT * FROM api_request_log' . ($apiErrorsOnly ? ' WHERE http_status >= 400' : '')
                                            . ' ORDER BY id DESC LIMIT ' . $limit)),
        // One row per client in the last 24 hours: the reporting device or the
        // program name (User-Agent), per token and address.
        'clients'  => systemRows($db->query("SELECT COALESCE(NULLIF(device_id, ''), NULLIF(client, ''), '-') AS who,
                                                    token_label, ip_address, MAX(created_at) AS last_seen, COUNT(*) AS requests,
                                                    SUM(CASE WHEN http_status >= 400 THEN 1 ELSE 0 END) AS errors
                                               FROM api_request_log WHERE created_at > datetime('now', '-1 day')
                                           GROUP BY who, token_label, ip_address ORDER BY last_seen DESC LIMIT 100")),
    ];
}
