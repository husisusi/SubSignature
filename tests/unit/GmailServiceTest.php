<?php
/**
 * Gmail connector (includes/GmailService.php) with a fake transport: Google is
 * never contacted. Covers the security rules: nothing is sent while the
 * connector is off, a preview or dry run sends nothing, only addresses of the
 * allowed domains are touched, the key file is checked and stored encrypted,
 * the original Gmail signature is saved before the first change and can be
 * put back, and "forget" only reports success for a managed mailbox.
 */

require_once __DIR__ . '/../../public_html/includes/GmailService.php';

/** Records every request; answers like Google would (token, read, write). */
final class FakeGmailTransport implements GmailTransport
{
    /** @var array list of [method, url, body] */
    public $calls = [];
    /** @var array address => signature currently "in Gmail" */
    public $gmail = [];

    public function request(string $method, string $url, array $headers, ?string $body): array
    {
        $this->calls[] = [$method, $url, $body];
        if ($url === GMAIL_TOKEN_URL) {
            return ['status' => 200, 'body' => json_encode(['access_token' => 'ya29.test-token-value', 'expires_in' => 3600])];
        }
        $email = rawurldecode(substr($url, strlen(GMAIL_API_PREFIX)));
        if ($method === 'GET') {
            return ['status' => 200, 'body' => json_encode(['sendAsEmail' => $email, 'signature' => $this->gmail[$email] ?? ''])];
        }
        $data = json_decode((string)$body, true);
        $this->gmail[$email] = (string)($data['signature'] ?? '');
        return ['status' => 200, 'body' => '{}'];
    }
}

/** A fresh state: connector off, no key, no mailboxes, no signatures. */
function gmailReset(): SQLite3
{
    global $db;
    GmailService::deleteKey($db);
    setSetting($db, 'gmail_domains', '');
    setSetting($db, 'gmail_image_base_url', '');
    setSetting($db, 'gmail_last_run', '');
    $db->exec('DELETE FROM gmail_mailboxes');
    $db->exec('DELETE FROM user_signatures');
    $db->exec("DELETE FROM users WHERE username = 'gmail.test'");
    $db->exec("INSERT INTO users (username, password_hash, email, role, is_active) VALUES ('gmail.test', 'x', 'gmail.test@example.com', 'user', 1)");
    return $db;
}

function gmailAddSignature(SQLite3 $db, string $name, string $email, int $active = 1): int
{
    $uid = (int)$db->querySingle("SELECT id FROM users WHERE username = 'gmail.test'");
    $st = $db->prepare("INSERT INTO user_signatures (user_id, name, role, email, phone, template, is_active) VALUES (?, ?, 'Engineer', ?, '+49 30 1234567', 'signature_minimal.html', ?)");
    $st->bindValue(1, $uid, SQLITE3_INTEGER);
    $st->bindValue(2, $name, SQLITE3_TEXT);
    $st->bindValue(3, $email, SQLITE3_TEXT);
    $st->bindValue(4, $active, SQLITE3_INTEGER);
    $st->execute();
    return (int)$db->lastInsertRowID();
}

function gmailKeyJson(int $bits = 2048, array $extra = []): string
{
    static $pems = [];
    if (!isset($pems[$bits])) {
        $key = openssl_pkey_new(['private_key_bits' => $bits, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        openssl_pkey_export($key, $pem);
        $pems[$bits] = $pem;
    }
    return (string)json_encode($extra + [
        'type'           => 'service_account',
        'project_id'     => 'demo-project',
        'private_key_id' => 'ABCDEF0123456789',
        'private_key'    => $pems[$bits],
        'client_email'   => 'Subsig-Sync@demo-project.iam.gserviceaccount.com',
        'client_id'      => '123456789012345678901',
        'token_uri'      => 'https://attacker.example.com/token',
    ]);
}

/** Connector switched on with a key and the domain example.com. */
function gmailSwitchOn(SQLite3 $db): void
{
    [$account] = GmailService::parseServiceAccount(gmailKeyJson());
    GmailService::storeKey($db, $account);
    setSetting($db, 'gmail_domains', 'example.com');
    setSetting($db, 'gmail_enabled', '1');
}

/** Runs $fn and returns the message of the GmailException it throws ('' = none). */
function gmailError(callable $fn): string
{
    try {
        $fn();
    } catch (GmailException $e) {
        return $e->getMessage();
    }
    return '';
}

function test_gmail_parse_domains_and_base_url(): void
{
    assertSame(['example.com', 'example.org'], GmailService::parseDomains("Example.com, example.org;\nexample.com\nnot a domain\n-bad-.com\n1.2.3.4"));
    assertSame('https://sig.example.com/subsig/', GmailService::normaliseBaseUrl('https://SIG.example.com/subsig'));
    assertSame('https://sig.example.com:8443/', GmailService::normaliseBaseUrl('https://sig.example.com:8443'));
    foreach (['http://sig.example.com/', 'https://user@sig.example.com/', 'https://sig.example.com/?a=1', 'https://sig.example.com/#x',
              'https://sig.example.com/a/../b/', 'javascript:alert(1)', 'ftp://sig.example.com/'] as $bad) {
        assertSame('', GmailService::normaliseBaseUrl($bad), $bad);
    }
}

function test_gmail_key_file_checks(): void
{
    [$acc, $err] = GmailService::parseServiceAccount(gmailKeyJson());
    assertSame('', $err);
    assertSame('subsig-sync@demo-project.iam.gserviceaccount.com', $acc['client_email'], 'lower case');
    assertSame('abcdef0123456789', $acc['private_key_id']);
    assertSame('123456789012345678901', $acc['client_id']);
    assertSame(['client_email', 'private_key', 'private_key_id', 'client_id'], array_keys($acc), 'token_uri and other entries are dropped');

    $cases = [
        ['', 'The key file is empty or too large.'],
        ['hello', 'The key file is not valid JSON.'],
        [gmailKeyJson(2048, ['type' => 'authorized_user']), 'This is not a service-account key (type must be "service_account").'],
        [gmailKeyJson(2048, ['client_email' => 'someone@gmail.com']), 'The key file has no valid client_email of a Google service account.'],
        [gmailKeyJson(2048, ['private_key' => 'nope']), 'The key file contains no private key.'],
        [gmailKeyJson(1024), 'The private key must be an RSA key with at least 2048 bits.'],
        [str_repeat(' ', GMAIL_KEY_MAX_BYTES + 1), 'The key file is empty or too large.'],
    ];
    foreach ($cases as [$json, $message]) {
        [$acc, $err] = GmailService::parseServiceAccount($json);
        assertSame(null, $acc, $message);
        assertSame($message, $err);
    }
}

function test_gmail_key_stored_encrypted_and_deleted(): void
{
    $db = gmailReset();
    gmailSwitchOn($db);
    $stored = getSetting($db, 'gmail_service_account', '');
    assertTrue($stored !== '' && strpos($stored, 'PRIVATE KEY') === false && strpos($stored, 'subsig-sync') === false, 'encrypted at rest');
    assertSame('subsig-sync@demo-project.iam.gserviceaccount.com', GmailService::keyInfo($db)['client_email']);
    assertNotContains('PRIVATE', (string)json_encode(GmailService::keyInfo($db)), 'keyInfo never returns the key');
    GmailService::deleteKey($db);
    assertFalse(GmailService::hasKey($db));
    assertFalse(GmailService::enabled($db), 'deleting the key switches the connector off');
    assertSame('', GmailService::keyInfo($db)['client_email']);
}

function test_gmail_off_contacts_nobody(): void
{
    $db = gmailReset();
    gmailSwitchOn($db);
    setSetting($db, 'gmail_enabled', '0');
    gmailAddSignature($db, 'Ada Example', 'ada@example.com');
    $db->exec("INSERT INTO gmail_mailboxes (email, signature_id, sent_sha256, backup_html, backup_saved_at, last_status) VALUES ('ada@example.com', 1, 'x', '<p>old</p>', datetime('now'), 'ok')");
    $fake = new FakeGmailTransport();
    $svc = new GmailService($db, $fake);
    $off = 'The Gmail connector is switched off.';
    assertSame($off, gmailError(function () use ($svc) { $svc->run(['apply' => true]); }), 'sync');
    assertSame($off, gmailError(function () use ($svc) { $svc->testAddress('ada@example.com'); }), 'test');
    assertSame($off, gmailError(function () use ($svc) { $svc->restore('ada@example.com'); }), 'restore');
    assertSame(1, count($svc->plan()), 'the preview still works locally');
    $dry = $svc->run(['apply' => false]);
    assertSame(1, $dry['counts']['pending'], 'dry run reports what would be written');
    assertSame([], $fake->calls, 'nothing was sent anywhere');
}

function test_gmail_only_allowed_domains(): void
{
    $db = gmailReset();
    gmailSwitchOn($db);
    gmailAddSignature($db, 'Ada Example', 'ada@example.com');
    gmailAddSignature($db, 'Out Side', 'someone@other.example.net');
    gmailAddSignature($db, 'Inactive', 'inactive@example.com', 0);
    $fake = new FakeGmailTransport();
    $svc = new GmailService($db, $fake);
    assertSame(['ada@example.com'], array_column($svc->plan(), 'email'), 'other domains and inactive signatures are left out');
    $outside = 'This address is not in one of the allowed Google Workspace domains.';
    assertSame($outside, gmailError(function () use ($svc) { $svc->testAddress('someone@other.example.net'); }));
    assertSame($outside, gmailError(function () use ($svc) { $svc->run(['apply' => true, 'only' => 'someone@other.example.net']); }));
    assertSame([], $fake->calls);
}

function test_gmail_sync_saves_original_and_restores_it(): void
{
    $db = gmailReset();
    gmailSwitchOn($db);
    gmailAddSignature($db, 'Ada Example', 'ada@example.com');
    $fake = new FakeGmailTransport();
    $fake->gmail['ada@example.com'] = '<p>Hand-made signature</p>';
    $svc = new GmailService($db, $fake);

    $r = $svc->run(['apply' => true]);
    assertSame(1, $r['counts']['written']);
    assertContains('Ada Example', $fake->gmail['ada@example.com'], 'the SubSignature signature was written');
    foreach ($fake->calls as [$method, $url]) {
        assertTrue($url === GMAIL_TOKEN_URL || strpos($url, GMAIL_API_PREFIX) === 0, 'only the two Google endpoints: ' . $url);
    }
    assertSame(['POST', 'GET', 'PATCH'], array_column($fake->calls, 0), 'token, read the original, write');
    $box = $svc->mailboxes()['ada@example.com'];
    assertSame('<p>Hand-made signature</p>', $box['backup_html'], 'original saved before the first change');

    $fake->calls = [];
    $r = $svc->run(['apply' => true]);
    assertSame(1, $r['counts']['unchanged'], 'unchanged signatures are not sent again');
    assertSame([], $fake->calls);

    $svc->restore('ada@example.com');
    assertSame('<p>Hand-made signature</p>', $fake->gmail['ada@example.com'], 'original put back');
    assertSame([], $svc->mailboxes(), 'no longer managed after a restore');
}

function test_gmail_forget_reports_unknown_mailboxes(): void
{
    $db = gmailReset();
    $db->exec("INSERT INTO gmail_mailboxes (email, signature_id, sent_sha256, last_status) VALUES ('kept@example.com', 1, 'x', 'ok')");
    $svc = new GmailService($db, new FakeGmailTransport());
    assertFalse($svc->forget('nobody@example.com'), 'not managed');
    assertTrue($svc->forget(' Kept@Example.com '), 'managed (address trimmed, any case)');
    assertSame([], $svc->mailboxes());
}
