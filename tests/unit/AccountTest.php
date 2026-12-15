<?php
/**
 * Account pages (includes/account.php) and the password policy: only name and
 * address change on the profile, the address stays unique, the own password
 * needs the current one (limited tries per account), the policy refuses what
 * bcrypt would silently cut off.
 */

require_once __DIR__ . '/../../public_html/includes/account.php';

function accountTestUser(SQLite3 $db, string $name, string $password = 'Start-Passw0rd-1'): int
{
    $db->exec("DELETE FROM users WHERE username = '" . SQLite3::escapeString($name) . "'");
    $st = $db->prepare("INSERT INTO users (username, password_hash, email, role, is_active) VALUES (?, ?, ?, 'user', 1)");
    $st->bindValue(1, $name, SQLITE3_TEXT);
    $st->bindValue(2, password_hash($password, PASSWORD_DEFAULT), SQLITE3_TEXT);
    $st->bindValue(3, $name . '@example.com', SQLITE3_TEXT);
    $st->execute();
    return (int)$db->lastInsertRowID();
}

function test_account_profile_rules(): void
{
    global $db;
    $id = accountTestUser($db, 'acc.one');
    accountTestUser($db, 'acc.two');
    assertSame('', accountUpdateProfile($db, $id, 'Ann One', 'ann@example.com'));
    $row = accountLoad($db, $id);
    assertSame(['Ann One', 'ann@example.com', 'acc.one', 'user'], [$row['full_name'], $row['email'], $row['username'], $row['role']]);
    assertSame('', accountUpdateProfile($db, $id, 'Ann One', ''), 'the address may be empty');
    assertSame('Invalid email address!', accountUpdateProfile($db, $id, 'Ann', 'not-an-address'));
    assertSame('This email address is already used by another account.', accountUpdateProfile($db, $id, 'Ann', 'ACC.TWO@example.com'));

    // Own-address rule: the address must stay (case only does not count as a change).
    accountUpdateProfile($db, $id, 'Ann', 'ann@example.com');
    assertContains('managed by an administrator', accountUpdateProfile($db, $id, 'Ann', 'boss@example.com', false));
    assertSame('ann@example.com', accountEmail($db, $id));
    assertSame('', accountUpdateProfile($db, $id, 'Ann Renamed', 'ANN@example.com', false), 'name may change, address kept');
    assertSame('ann@example.com', accountEmail($db, $id), 'stored address unchanged');
    assertSame(null, accountLoad($db, 999999));
}

function test_account_password_change(): void
{
    global $db;
    $db->exec('DELETE FROM rate_limits');
    $id = accountTestUser($db, 'acc.pw');
    assertSame([null, 'All fields are required!', false], accountChangePassword($db, $id, '', 'New-Passw0rd-2', 'New-Passw0rd-2'));
    assertSame([null, 'New passwords do not match!', false], accountChangePassword($db, $id, 'Start-Passw0rd-1', 'New-Passw0rd-2', 'New-Passw0rd-3'));
    assertSame('The new password must differ from the current one!', accountChangePassword($db, $id, 'Start-Passw0rd-1', 'Start-Passw0rd-1', 'Start-Passw0rd-1')[1]);
    assertContains('Password too weak', accountChangePassword($db, $id, 'Start-Passw0rd-1', 'weak', 'weak')[1]);

    [$hash, $error, $wrong] = accountChangePassword($db, $id, 'Wrong-Passw0rd-1', 'New-Passw0rd-2', 'New-Passw0rd-2');
    assertSame([null, 'Current password is incorrect!', true], [$hash, $error, $wrong]);

    [$hash, $error] = accountChangePassword($db, $id, 'Start-Passw0rd-1', 'New-Passw0rd-2', 'New-Passw0rd-2');
    assertSame('', $error);
    assertTrue(password_verify('New-Passw0rd-2', (string)$db->querySingle("SELECT password_hash FROM users WHERE id = $id")));
    assertSame($hash, $db->querySingle("SELECT password_hash FROM users WHERE id = $id"));

    for ($i = 0; $i < 5; $i++) {
        accountChangePassword($db, $id, 'Wrong-' . $i . '-Passw0rd', 'Other-Passw0rd-3', 'Other-Passw0rd-3');
    }
    assertSame('Too many attempts. Please try again in 15 minutes.', accountChangePassword($db, $id, 'New-Passw0rd-2', 'Other-Passw0rd-3', 'Other-Passw0rd-3')[1],
        'even the right password waits');
    $db->exec('DELETE FROM rate_limits');
}

function test_password_policy_length_in_bytes(): void
{
    assertSame([], validatePasswordPolicy('Aa1' . str_repeat('x', 69)), '72 bytes are fine');
    assertContains('72 bytes', implode(' ', validatePasswordPolicy('Aa1' . str_repeat('x', 70))), '73 bytes are not');
    assertContains('72 bytes', implode(' ', validatePasswordPolicy('Aa1' . str_repeat('ü', 35))), 'ü counts as two bytes');
    assertSame([], validatePasswordPolicy('Aa1' . str_repeat('ü', 34)));
}
