<?php
/**
 * API tokens (includes/api_tokens.php): format and storage (only the hash and
 * a short prefix), the input checks of the create form, the states the list
 * shows (the same rules as api/v1/index.php) and revoking / deleting.
 */

require_once __DIR__ . '/../../public_html/includes/api_tokens.php';

/** Id of the user who creates the test tokens. */
function apiTestUser(SQLite3 $db): int
{
    $id = (int)$db->querySingle("SELECT id FROM users WHERE username = 'api.test'");
    if ($id === 0) {
        $db->exec("INSERT INTO users (username, password_hash, email, role, is_active) VALUES ('api.test', 'x', 'api.test@example.com', 'technician', 1)");
        $id = (int)$db->lastInsertRowID();
    }
    return $id;
}

function test_api_token_created_and_only_hash_stored(): void
{
    global $db;
    $db->exec('DELETE FROM api_tokens');
    $uid = apiTestUser($db);
    $token = apiTokenCreate($db, 'Office laptops', 90, ['signatures:read', 'status:write'], $uid);
    assertTrue((bool)preg_match('/^ssg_[0-9a-f]{64}$/', $token), 'format');
    $row = $db->querySingle('SELECT * FROM api_tokens', true);
    assertSame(hash('sha256', $token), $row['token_hash']);
    assertSame(substr($token, 0, 10), $row['token_prefix']);
    assertSame('signatures:read,status:write', $row['scope']);
    assertNotContains(substr($token, 10), (string)json_encode($row), 'the clear text is not stored');
    $days = (strtotime($row['expires_at'] . ' UTC') - time()) / 86400;
    assertTrue($days > 89.9 && $days <= 90, 'expires in 90 days');

    assertSame($uid, $row['created_by']);
    apiTokenCreate($db, 'Forever', 0, ['signatures:read'], $uid);
    assertSame(null, $db->querySingle("SELECT expires_at FROM api_tokens WHERE label = 'Forever'"), 'never expires');
    assertTrue(apiTokenCreate($db, 'A', 30, ['signatures:read'], $uid) !== apiTokenCreate($db, 'B', 30, ['signatures:read'], $uid), 'random');
}

function test_api_token_input_checks(): void
{
    assertSame(['signatures:read', 'status:write'], apiTokenScopes(['status:write', 'admin:all', 'signatures:read', 'status:write']), 'known scopes only, fixed order');
    assertSame([], apiTokenScopes('signatures:read'), 'a string is not a list');
    assertSame([], apiTokenScopes([['signatures:read']]), 'nested values are ignored');
    assertSame('', apiTokenInputError('Office', 90, ['signatures:read']));
    assertSame('Please enter a label (for example the machine or deployment name).', apiTokenInputError('', 90, ['signatures:read']));
    assertSame('Invalid expiry.', apiTokenInputError('Office', 7, ['signatures:read']));
    assertSame('Invalid expiry.', apiTokenInputError('Office', -1, ['signatures:read']));
    assertSame('Please choose at least one permission.', apiTokenInputError('Office', 0, []));
    assertSame(API_TOKEN_EXPIRY_DAYS, array_keys(apiTokenExpiryLabels()), 'every choice has a label');
}

function test_api_token_states_match_the_api(): void
{
    $now = strtotime('2026-06-01 12:00:00 UTC');
    assertSame('active', apiTokenState(['expires_at' => null, 'revoked_at' => null], $now));
    assertSame('active', apiTokenState(['expires_at' => '2026-06-01 12:00:01', 'revoked_at' => null], $now));
    assertSame('expired', apiTokenState(['expires_at' => '2026-06-01 12:00:00', 'revoked_at' => null], $now), 'the API refuses at the exact second');
    assertSame('revoked', apiTokenState(['expires_at' => '2026-05-01 12:00:00', 'revoked_at' => '2026-04-01 10:00:00'], $now), 'revoked wins');
}

function test_api_token_revoke_and_delete(): void
{
    global $db;
    $db->exec('DELETE FROM api_tokens');
    apiTokenCreate($db, 'Office', 30, ['signatures:read'], apiTestUser($db));
    $id = (int)$db->lastInsertRowID();
    assertTrue(apiTokenRemove($db, $id, false), 'revoked');
    assertFalse(apiTokenRemove($db, $id, false), 'a second revoke changes nothing');
    $list = apiTokenList($db);
    assertSame('revoked', $list[0]['state']);
    assertSame(['signatures:read'], $list[0]['scopes']);
    assertFalse(array_key_exists('token_hash', $list[0]), 'the list never carries the hash');
    assertTrue(apiTokenRemove($db, $id, true), 'deleted');
    assertFalse(apiTokenRemove($db, 999999, true), 'unknown id');
    assertSame([], apiTokenList($db));
}
