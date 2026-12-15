<?php
/**
 * account.php - rules of the account pages: My Profile (profile.php) and
 * Change Password (change_password.php). Kept free of output and redirects,
 * so the unit tests check exactly what the pages do.
 */

if (!defined('SUBSIG_BOOTSTRAPPED')) {
    http_response_code(404);
    exit;
}

/** Account data shown on the profile page; null when the account does not exist. */
function accountLoad(SQLite3 $db, int $userId): ?array
{
    $stmt = $db->prepare('SELECT u.id, u.username, u.email, u.full_name, u.role, u.created_at, u.last_login,
                                 COALESCE(u.auth_source, \'local\') AS auth_source,
                                 (SELECT COUNT(*) FROM user_signatures s WHERE s.user_id = u.id) AS signatures
                            FROM users u WHERE u.id = ?');
    $stmt->bindValue(1, $userId, SQLITE3_INTEGER);
    $row = $stmt->execute()->fetchArray(SQLITE3_ASSOC);
    if (!$row) {
        return null;
    }
    $row['signatures'] = (int)$row['signatures'];
    return $row;
}

/**
 * Saves name and address of an account. Only these two fields can change
 * here - user name, role and status are never read from the form.
 * Returns '' or the error text.
 *
 * @param bool $mayChangeEmail false = the address must stay as it is (own-address rule for users)
 */
function accountUpdateProfile(SQLite3 $db, int $userId, string $fullName, string $email, bool $mayChangeEmail = true): string
{
    // While users may only use their own address in signatures, the account
    // address is that address - so a user must not change it (otherwise they
    // could take over another person's address). Administrators still can.
    if (!$mayChangeEmail) {
        $current = accountEmail($db, $userId);
        if (!sameAddress($current, $email)) {
            return t('Your email address is managed by an administrator. Please ask an administrator to change it.');
        }
        $email = $current;
    }
    if ($email !== '' && !filter_var($email, FILTER_VALIDATE_EMAIL)) {
        return t('Invalid email address!');
    }
    if ($email !== '') {
        // The address stays unique in any capitals (also checked at registration).
        $chk = $db->prepare('SELECT COUNT(*) FROM users WHERE LOWER(email) = LOWER(?) AND id != ?');
        $chk->bindValue(1, $email, SQLITE3_TEXT);
        $chk->bindValue(2, $userId, SQLITE3_INTEGER);
        if ((int)$chk->execute()->fetchArray(SQLITE3_NUM)[0] > 0) {
            return t('This email address is already used by another account.');
        }
    }
    $stmt = $db->prepare('UPDATE users SET full_name = ?, email = ? WHERE id = ?');
    $stmt->bindValue(1, $fullName, SQLITE3_TEXT);
    $stmt->bindValue(2, $email, SQLITE3_TEXT);
    $stmt->bindValue(3, $userId, SQLITE3_INTEGER);
    $stmt->execute();
    return '';
}

/**
 * Checks and sets a new own password. Returns [new hash or null, error text,
 * true when the current password was wrong].
 * Guessing the current password is limited per account (not per session or
 * address): five wrong tries in 15 minutes.
 */
function accountChangePassword(SQLite3 $db, int $userId, string $current, string $new, string $confirm): array
{
    if (rateLimitIsBlocked('change_password', 5, 900, 'uid:' . $userId)) {
        return [null, t('Too many attempts. Please try again in 15 minutes.'), false];
    }
    if ($current === '' || $new === '' || $confirm === '') {
        return [null, t('All fields are required!'), false];
    }
    if ($new !== $confirm) {
        return [null, t('New passwords do not match!'), false];
    }
    $policy = validatePasswordPolicy($new);
    if ($policy) {
        return [null, t('Password too weak: {details}.', ['details' => implode('; ', $policy)]), false];
    }
    if ($new === $current) {
        return [null, t('The new password must differ from the current one!'), false];
    }
    $stmt = $db->prepare('SELECT password_hash FROM users WHERE id = ?');
    $stmt->bindValue(1, $userId, SQLITE3_INTEGER);
    $hash = $stmt->execute()->fetchArray(SQLITE3_NUM)[0] ?? null;
    if (!is_string($hash) || !password_verify($current, $hash)) {
        rateLimitHit('change_password', 900, 'uid:' . $userId);
        return [null, t('Current password is incorrect!'), true];
    }
    $newHash = password_hash($new, PASSWORD_DEFAULT);
    $update = $db->prepare('UPDATE users SET password_hash = ? WHERE id = ?');
    $update->bindValue(1, $newHash, SQLITE3_TEXT);
    $update->bindValue(2, $userId, SQLITE3_INTEGER);
    $update->execute();
    rateLimitReset('change_password', 'uid:' . $userId);
    return [$newHash, '', false];
}
