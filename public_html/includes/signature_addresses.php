<?php
/**
 * includes/signature_addresses.php - which email address a signature may use,
 * and what happens when an address is used twice (2.1.1).
 *
 * Why it matters: the Gmail connector and the HCL Domino agent install, per
 * address, the newest ACTIVE signature. The address of a signature therefore
 * decides whose mailbox it ends up in.
 *
 * 1. Own address only (setting "signature_own_address_only", default on):
 *    a user (role "user") may only use the address of their own account - in
 *    the generator, when editing, when switching a signature on and in their
 *    own CSV import. Technicians and administrators (and their imports) may use
 *    any address. While the rule is on, users cannot change their account
 *    address themselves (see includes/account.php), otherwise they could take
 *    over another person's address that way.
 *
 * 2. Duplicate addresses (setting "signature_duplicate_policy"):
 *    "deactivate" (default): when a signature becomes active with an address
 *    that other active signatures already use - created, imported, edited to a
 *    new address or switched on - the OTHER ones are deactivated (never
 *    deleted). Only the newest stays active. "warn": nothing is changed, the
 *    user is told how many other active signatures use the address.
 *
 * Addresses are compared without regard to upper/lower case (ASCII), exactly
 * like SQLite's NOCASE collation the queries use (index since schema 12).
 */

if (!defined('SUBSIG_BOOTSTRAPPED')) {
    http_response_code(404);
    exit;
}

const ADDRESS_POLICY_DEACTIVATE = 'deactivate';
const ADDRESS_POLICY_WARN       = 'warn';

/** True while users may only use the address of their own account. */
function addressOwnOnly($db): bool
{
    return getSetting($db, 'signature_own_address_only', '1') !== '0';
}

/** "deactivate" (default) or "warn". */
function addressDuplicatePolicy($db): string
{
    return getSetting($db, 'signature_duplicate_policy', ADDRESS_POLICY_DEACTIVATE) === ADDRESS_POLICY_WARN
        ? ADDRESS_POLICY_WARN : ADDRESS_POLICY_DEACTIVATE;
}

/** Lower case for ASCII letters only - the same rule as SQLite's NOCASE. */
function addressKey(string $email): string
{
    return strtr(trim($email), 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz');
}

/** True when two addresses are the same for SubSignature. */
function sameAddress(string $a, string $b): bool
{
    return addressKey($a) === addressKey($b);
}

/** Email address of an account ('' when the account has none or does not exist). */
function accountEmail($db, int $userId): string
{
    $st = $db->prepare('SELECT email FROM users WHERE id = ?');
    $st->bindValue(1, $userId, SQLITE3_INTEGER);
    $row = $st->execute()->fetchArray(SQLITE3_NUM);
    return $row ? trim((string)$row[0]) : '';
}

/**
 * May this person use this address in a signature? '' = yes, otherwise the
 * reason (translated). Technicians and administrators may use any address.
 */
function signatureAddressError($db, int $actorId, bool $actorIsStaff, string $email): string
{
    if ($actorIsStaff || !addressOwnOnly($db)) {
        return '';
    }
    $own = accountEmail($db, $actorId);
    if ($own === '') {
        return t('Your account has no email address, so you can only use signatures that an administrator prepared. Please ask an administrator to add your address.');
    }
    if (!sameAddress($own, $email)) {
        return t('You can only use the email address of your own account ({email}).', ['email' => $own]);
    }
    return '';
}

/**
 * Active signatures that use this address, without the given IDs.
 *
 * @return array<int, array{id:int, user_id:int}>
 */
function activeSignaturesWithAddress($db, string $email, array $excludeIds = []): array
{
    $exclude = array_values(array_unique(array_map('intval', $excludeIds)));
    $sql = 'SELECT id, user_id FROM user_signatures WHERE email = ? COLLATE NOCASE AND COALESCE(is_active, 1) <> 0';
    if ($exclude) {
        $sql .= ' AND id NOT IN (' . implode(',', array_fill(0, count($exclude), '?')) . ')';
    }
    $st = $db->prepare($sql . ' ORDER BY id');
    $st->bindValue(1, trim($email), SQLITE3_TEXT);
    foreach ($exclude as $i => $id) {
        $st->bindValue($i + 2, $id, SQLITE3_INTEGER);
    }
    $out = [];
    $res = $st->execute();
    while ($r = $res->fetchArray(SQLITE3_ASSOC)) {
        $out[] = ['id' => (int)$r['id'], 'user_id' => (int)$r['user_id']];
    }
    return $out;
}

/**
 * The duplicate rule for signature $keepId, which is active with address
 * $email (just created, imported, edited to this address or switched on).
 * "deactivate": the other active signatures with this address are switched
 * off (never deleted; ldap_auto_off = 0, so the scheduled LDAP import never
 * switches them on again by itself). "warn": nothing changes.
 * Runs inside the caller's transaction when there is one.
 *
 * @return array{others:int, deactivated:int, ids:int[]}
 */
function applyAddressRule($db, string $email, int $keepId, ?string $policy = null): array
{
    $policy = $policy ?? addressDuplicatePolicy($db);
    $others = activeSignaturesWithAddress($db, $email, [$keepId]);
    $result = ['others' => count($others), 'deactivated' => 0, 'ids' => []];
    if (!$others || $policy !== ADDRESS_POLICY_DEACTIVATE) {
        return $result;
    }
    $off = $db->prepare("UPDATE user_signatures SET is_active = 0, ldap_auto_off = 0, updated_at = datetime('now')
                         WHERE id = ? AND COALESCE(is_active, 1) <> 0");
    foreach ($others as $other) {
        $off->bindValue(1, $other['id'], SQLITE3_INTEGER);
        $off->execute();
        if ($db->changes() > 0) {
            $result['deactivated']++;
            $result['ids'][] = $other['id'];
        }
        $off->reset();
    }
    return $result;
}

/** Adds the result of one applyAddressRule() call to a running total. */
function addressRuleAdd(array $total, array $one): array
{
    $total += ['others' => 0, 'deactivated' => 0, 'ids' => []];
    $total['others'] += (int)($one['others'] ?? 0);
    $total['deactivated'] += (int)($one['deactivated'] ?? 0);
    $total['ids'] = array_merge($total['ids'], (array)($one['ids'] ?? []));
    return $total;
}

/** One sentence about the result of the rule, '' when there is nothing to say. */
function addressRuleMessage(array $result): string
{
    if ((int)($result['deactivated'] ?? 0) > 0) {
        return t('Older signatures with the same email address deactivated: {count}. Only the newest one stays active.', ['count' => (int)$result['deactivated']]);
    }
    if ((int)($result['others'] ?? 0) > 0) {
        return t('Note: other active signatures with the same email address: {count}.', ['count' => (int)$result['others']]);
    }
    return '';
}

/** Writes the deactivations of one action to the security log (IDs capped at 50). */
function logAddressRule($db, ?int $actorId, string $context, array $result): void
{
    $ids = array_map('intval', (array)($result['ids'] ?? []));
    if (!$ids) {
        return;
    }
    logSecurityEventToDB($db, 'SIGNATURE_DUPLICATES_DEACTIVATED', $actorId,
        $context . ': ' . count($ids) . ' (ids ' . implode(',', array_slice($ids, 0, 50)) . (count($ids) > 50 ? ', ...' : '') . ')');
}

/**
 * Numbers for the system status:
 *   duplicates = addresses used by more than one active signature
 *   foreign    = active signatures of user accounts (role "user") whose address
 *                is not the account's own address
 */
function addressHealthCounts($db): array
{
    $dup = (int)$db->querySingle('SELECT COUNT(*) FROM (SELECT 1 FROM user_signatures WHERE COALESCE(is_active, 1) <> 0
                                  GROUP BY email COLLATE NOCASE HAVING COUNT(*) > 1)');
    $foreign = (int)$db->querySingle("SELECT COUNT(*) FROM user_signatures s JOIN users u ON u.id = s.user_id
                                      WHERE COALESCE(s.is_active, 1) <> 0 AND u.role = 'user'
                                        AND (u.email IS NULL OR u.email = '' OR u.email <> s.email COLLATE NOCASE)");
    return ['duplicates' => $dup, 'foreign' => $foreign];
}

/** SQL condition: signature s shares its address with another active signature (optionally only of the same user). */
function addressDuplicateSql(bool $sameUserOnly): string
{
    return 'COALESCE(s.is_active, 1) <> 0 AND EXISTS (SELECT 1 FROM user_signatures d WHERE d.email = s.email COLLATE NOCASE
            AND d.id <> s.id AND COALESCE(d.is_active, 1) <> 0' . ($sameUserOnly ? ' AND d.user_id = s.user_id' : '') . ')';
}

/** SQL condition: active signature s of a user account (role "user") with an address that is not the account's own. */
function addressForeignSql(): string
{
    return "COALESCE(s.is_active, 1) <> 0 AND EXISTS (SELECT 1 FROM users fu WHERE fu.id = s.user_id AND fu.role = 'user'
            AND (fu.email IS NULL OR fu.email = '' OR fu.email <> s.email COLLATE NOCASE))";
}
