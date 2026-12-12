<?php
/**
 * System section (includes/system_admin.php): the actions of the user list
 * (own account never, last administrator kept, password policy, roles from
 * the list only, signatures go with a deleted account), the numbers above the
 * list, how serious a security event is and how the alerts are counted, the
 * log lists and times.
 */

require_once __DIR__ . '/../../public_html/includes/system_admin.php';

/** A fresh set of accounts: two administrators, a technician, a user with two signatures. */
function sysReset(): array
{
    global $db;
    $db->exec("DELETE FROM users WHERE username LIKE 'sys.%'");
    $ids = [];
    foreach (['sys.admin1' => 'admin', 'sys.admin2' => 'admin', 'sys.tech' => 'technician', 'sys.user' => 'user'] as $name => $role) {
        $st = $db->prepare("INSERT INTO users (username, password_hash, email, role, is_active) VALUES (?, 'x', ?, ?, 1)");
        $st->bindValue(1, $name, SQLITE3_TEXT);
        $st->bindValue(2, $name . '@example.com', SQLITE3_TEXT);
        $st->bindValue(3, $role, SQLITE3_TEXT);
        $st->execute();
        $ids[$name] = (int)$db->lastInsertRowID();
    }
    foreach ([1, 2] as $n) {
        $db->exec("INSERT INTO user_signatures (user_id, name, email) VALUES ({$ids['sys.user']}, 'Sig $n', 'sig$n@example.com')");
    }
    return $ids;
}

function sysRole(string $name): ?array
{
    global $db;
    $row = $db->querySingle("SELECT role, is_active FROM users WHERE username = '" . SQLite3::escapeString($name) . "'", true);
    return $row ?: null;
}

function test_system_own_account_is_never_changed(): void
{
    global $db;
    $ids = sysReset();
    $me = $ids['sys.admin1'];
    foreach (['reset_password', 'deactivate', 'delete', 'set_role'] as $action) {
        [$type, $text] = systemUserAction($db, $me, $action, $me, ['new_password' => 'Other-Passw0rd-1', 'role' => 'user']);
        assertSame('error', $type, $action);
        assertSame('You cannot change your own account here.', $text, $action);
    }
    assertSame(['role' => 'admin', 'is_active' => 1], sysRole('sys.admin1'));
}

function test_system_last_administrator_remains(): void
{
    global $db;
    $ids = sysReset();
    // Make admin2 the only other active administrator besides admin1, then let
    // admin2 try to remove admin1's power while admin1 is the last active one.
    $db->exec("UPDATE users SET is_active = 0 WHERE role = 'admin' AND username NOT LIKE 'sys.%'");
    $db->exec("UPDATE users SET is_active = 0 WHERE username = 'sys.admin2'");
    foreach (['deactivate', 'delete'] as $action) {
        [$type, $text] = systemUserAction($db, $ids['sys.admin2'], $action, $ids['sys.admin1'], []);
        assertSame(['error', 'At least one active administrator must remain.'], [$type, $text], $action);
    }
    [$type] = systemUserAction($db, $ids['sys.admin2'], 'set_role', $ids['sys.admin1'], ['role' => 'technician']);
    assertSame('error', $type, 'demote');
    assertSame(['role' => 'admin', 'is_active' => 1], sysRole('sys.admin1'));
    $db->exec("UPDATE users SET is_active = 1 WHERE role = 'admin'");
}

function test_system_password_roles_and_delete(): void
{
    global $db;
    $ids = sysReset();
    $me = $ids['sys.admin1'];
    [$type, $text] = systemUserAction($db, $me, 'reset_password', $ids['sys.tech'], ['new_password' => 'short']);
    assertSame('error', $type);
    assertContains('Password too weak', $text);
    [$type] = systemUserAction($db, $me, 'reset_password', $ids['sys.tech'], ['new_password' => ['Array-Passw0rd-1']]);
    assertSame('error', $type, 'a list is not a password');
    $db->exec("UPDATE users SET failed_login_attempts = 5, account_locked_until = datetime('now', '+1 hour') WHERE id = " . $ids['sys.tech']);
    [$type] = systemUserAction($db, $me, 'reset_password', $ids['sys.tech'], ['new_password' => 'New-Passw0rd-42']);
    assertSame('success', $type);
    $row = $db->querySingle('SELECT password_hash, failed_login_attempts, account_locked_until FROM users WHERE id = ' . $ids['sys.tech'], true);
    assertTrue(password_verify('New-Passw0rd-42', $row['password_hash']));
    assertSame(0, (int)$row['failed_login_attempts']);
    assertSame(null, $row['account_locked_until']);

    assertSame(['error', 'Invalid role.'], systemUserAction($db, $me, 'set_role', $ids['sys.tech'], ['role' => 'root']));
    assertSame(['error', 'Invalid role.'], systemUserAction($db, $me, 'set_role', $ids['sys.tech'], ['role' => ['admin']]));
    assertSame('success', systemUserAction($db, $me, 'set_role', $ids['sys.tech'], ['role' => 'user'])[0]);
    assertSame('user', sysRole('sys.tech')['role']);
    assertSame(['', ''], systemUserAction($db, $me, 'unknown', $ids['sys.tech'], []));
    assertSame(['error', 'User not found.'], systemUserAction($db, $me, 'delete', 999999, []));

    $list = array_column(systemUserList($db), null, 'username');
    assertSame(2, $list['sys.user']['signatures']);
    assertSame('success', systemUserAction($db, $me, 'delete', $ids['sys.user'], [])[0]);
    assertSame(0, (int)$db->querySingle('SELECT COUNT(*) FROM user_signatures WHERE user_id = ' . $ids['sys.user']), 'signatures go with the account');
}

function test_system_user_stats(): void
{
    $stats = systemUserStats([
        ['role' => 'admin', 'is_active' => 1], ['role' => 'technician', 'is_active' => 1],
        ['role' => 'user', 'is_active' => 0], ['role' => 'user', 'is_active' => 1],
    ]);
    assertSame(['total' => 4, 'active' => 3, 'admins' => 1, 'technicians' => 1, 'inactive' => 1], $stats);
}

function test_system_security_levels_and_alerts(): void
{
    global $db;
    assertSame('danger', securityEventLevel('LOGIN_FAILED'));
    assertSame('danger', securityEventLevel('CSRF_FAILED'));
    assertSame('danger', securityEventLevel('ACCOUNT_LOCKED'));
    assertSame('danger', securityEventLevel('UNAUTHORIZED_ACCESS'));
    assertSame('danger', securityEventLevel('IMPORT_DENIED'));
    assertSame('warning', securityEventLevel('RATE_LIMIT_EXCEEDED'));
    assertSame('success', securityEventLevel('LOGIN_SUCCESS'));
    assertSame('info', securityEventLevel('CONFIG_CHANGED'));

    $db->exec('DELETE FROM security_events');
    foreach (['LOGIN_FAILED', 'UNAUTHORIZED_ACCESS', 'RATE_LIMIT_EXCEEDED', 'LOGIN_SUCCESS', 'CONFIG_CHANGED'] as $type) {
        $db->exec("INSERT INTO security_events (event_type, ip_address) VALUES ('$type', '192.0.2.1')");
    }
    $db->exec("INSERT INTO security_events (event_type, ip_address, created_at) VALUES ('LOGIN_FAILED', '192.0.2.1', datetime('now', '-2 days'))");
    assertSame(3, securityAlertCount($db), 'last 24 hours, danger and warning');
    assertSame(3, systemLogStats($db)['security_alerts']);
}

function test_system_log_lists_and_times(): void
{
    global $db;
    $db->exec('DELETE FROM api_request_log');
    for ($i = 0; $i < 30; $i++) {
        $status = $i % 10 === 0 ? 401 : 200;
        $db->exec("INSERT INTO api_request_log (method, endpoint, http_status, result) VALUES ('GET', '/signatures', $status, 'x')");
    }
    assertSame(10, count(systemLogLists($db, 10, false)['api']));
    assertSame(3, count(systemLogLists($db, 50, true)['api']), 'only errors');
    assertSame(30, count(systemLogLists($db, 7, false)['api']), 'unknown row count -> 50');
    assertSame('', storedTime(''));
    assertSame('not a time', storedTime('not a time'));
    assertSame(date('Y-m-d H:i', strtotime('2026-06-01 10:00:00 UTC')), storedTime('2026-06-01 10:00:00'));
}
