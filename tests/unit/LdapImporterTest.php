<?php
/**
 * LDAP import logic (LdapImporter, LdapConfig) with a fake directory: which entries
 * are skipped, how create / update / unchanged are decided, what an import writes,
 * and the checks of the settings form. No LDAP server and no network are needed.
 */

require_once __DIR__ . '/../../public_html/includes/LdapService.php';
require_once __DIR__ . '/../../public_html/includes/LdapImporter.php';

/** Directory stand-in: returns the given entries for every search. */
final class FakeDirectory implements LdapClientInterface
{
    /** @var array */
    private $entries;

    public function __construct(array $entries)
    {
        $this->entries = $entries;
    }

    public function search(string $baseDn, string $filter, array $attributes, int $limit = 0): array
    {
        return $limit > 0 ? array_slice($this->entries, 0, $limit) : $this->entries;
    }
}

/** One directory entry in the normalised form of LdapClientInterface::search(). */
function ldapEntry(string $id, string $mail, string $name, string $title = '', string $phone = '', string $mobile = ''): array
{
    $attrs = ['objectguid' => [$id], 'mail' => [$mail], 'displayname' => [$name], 'samaccountname' => [strstr($mail, '@', true) ?: $mail]];
    if ($title !== '') {
        $attrs['title'] = [$title];
    }
    if ($phone !== '') {
        $attrs['telephonenumber'] = [$phone];
    }
    if ($mobile !== '') {
        $attrs['mobile'] = [$mobile];
    }
    return ['dn' => 'CN=' . $name . ',OU=Staff,DC=example,DC=com', 'attributes' => $attrs];
}

/** Fresh tables for one test; returns [config, id of user anna, id of user ben]. */
function ldapTestSetup(): array
{
    global $db;
    $db->exec('DELETE FROM signature_tag_map');
    $db->exec('DELETE FROM signature_tags');
    $db->exec('DELETE FROM user_signatures');
    $db->exec("DELETE FROM users WHERE username IN ('anna', 'ben', 'carl')");
    $ins = $db->prepare('INSERT INTO users (username, password_hash, email, role, is_active, full_name) VALUES (?, ?, ?, ?, ?, ?)');
    $ids = [];
    foreach ([['anna', 'anna@example.com', 1, 'Anna Admin'], ['ben', 'ben@example.com', 1, ''], ['carl', 'carl@example.com', 0, '']] as $u) {
        $ins->bindValue(1, $u[0]);
        $ins->bindValue(2, 'x');
        $ins->bindValue(3, $u[1]);
        $ins->bindValue(4, 'user');
        $ins->bindValue(5, $u[2], SQLITE3_INTEGER);
        $ins->bindValue(6, $u[3]);
        $ins->execute();
        $ins->reset();
        $ids[] = (int)$db->lastInsertRowID();
    }
    $cfg = LdapConfig::defaults();
    $cfg['attr_id'] = 'objectGUID';
    $cfg['attr_mobile'] = 'mobile';
    return [$cfg, $ids[0], $ids[1]];
}

function ldapRowsByEmail(array $rows): array
{
    $out = [];
    foreach ($rows as $r) {
        $out[$r['email'] !== '' ? $r['email'] : '#' . $r['idx']] = $r;
    }
    return $out;
}

function test_ldap_fetch_rows_validates_entries(): void
{
    global $db;
    [$cfg] = ldapTestSetup();
    $importer = new LdapImporter($db, $cfg);
    $result = $importer->fetchRows(new FakeDirectory([
        ldapEntry('g1', 'anna@example.com', 'Anna Example', 'Engineer', '+49 30 1234567', '+49 170 1234567'),
        ldapEntry('g2', 'not-an-address', 'Broken Mail'),
        ldapEntry('g1', 'other@example.com', 'Same Id'),                      // duplicate unique ID
        ldapEntry('g3', 'ANNA@example.com', 'Same Mail'),                     // duplicate address
        ldapEntry('g4', 'ben@example.com', '', '', 'call me', 'abc'),         // no name, bad numbers
    ]));
    assertFalse($result['truncated']);
    $rows = $result['rows'];
    assertSame(5, count($rows));
    assertSame([0, 1, 2, 3, 4], array_column($rows, 'idx'), 'idx = position');
    assertSame('pending', $rows[0]['action']);
    assertSame('+49 170 1234567', $rows[0]['mobile']);
    assertSame('skip', $rows[1]['action'], 'invalid address skipped');
    assertSame('skip', $rows[2]['action'], 'duplicate unique ID skipped');
    assertSame('skip', $rows[3]['action'], 'duplicate address skipped (case-insensitive)');
    assertSame('ben', $rows[4]['name'], 'name falls back to the user name');
    assertSame('', $rows[4]['phone'], 'invalid phone dropped');
    assertSame('', $rows[4]['mobile'], 'invalid mobile dropped');

    $cfg['attr_mobile'] = '';
    $rows = (new LdapImporter($db, $cfg))->fetchRows(new FakeDirectory([ldapEntry('g1', 'anna@example.com', 'Anna', '', '', '+49 170 1')]))['rows'];
    assertSame(null, $rows[0]['mobile'], 'unmapped mobile = keep the stored value');
}

function test_ldap_evaluate_targets(): void
{
    global $db;
    [$cfg, $anna] = ldapTestSetup();
    $importer = new LdapImporter($db, $cfg);
    $stored = $importer->fetchRows(new FakeDirectory([
        ldapEntry('g1', 'anna@example.com', 'Anna Example'),
        ldapEntry('g2', 'carl@example.com', 'Carl Inactive'),
        ldapEntry('g3', 'nobody@example.com', 'No Account'),
    ]));

    $auto = ldapRowsByEmail($importer->evaluate($stored['rows'], 'auto', '', false)['rows']);
    assertSame('create', $auto['anna@example.com']['action']);
    assertSame($anna, $auto['anna@example.com']['user_id']);
    assertSame('Anna Admin (anna)', $auto['anna@example.com']['user']);
    assertSame('skip', $auto['carl@example.com']['action'], 'inactive account is no target');
    assertSame('skip', $auto['nobody@example.com']['action']);

    $fixed = $importer->evaluate($stored['rows'], (string)$anna, '', false);
    assertSame(['create' => 3, 'update' => 0, 'unchanged' => 0, 'skip' => 0, 'total' => 3], $fixed['counts'], 'fixed target takes all');

    assertSame('auto', $importer->normalizeTarget('auto'));
    assertSame((string)$anna, $importer->normalizeTarget((string)$anna));
    assertSame(null, $importer->normalizeTarget('0'));
    assertSame(null, $importer->normalizeTarget('1 OR 1=1'));
    assertSame(null, $importer->normalizeTarget('999999'), 'unknown user');
}

function test_ldap_apply_plan_create_update_unchanged(): void
{
    global $db;
    [$cfg, $anna, $ben] = ldapTestSetup();
    // A signature typed in by hand is never touched by the import.
    $db->exec("INSERT INTO user_signatures (user_id, name, role, email, phone, template, source) VALUES ($anna, 'Manual', 'x', 'anna@example.com', '', 'signature_default.html', 'manual')");
    $importer = new LdapImporter($db, $cfg);
    $stored = $importer->fetchRows(new FakeDirectory([
        ldapEntry('g1', 'anna@example.com', 'Anna Example', 'Engineer', '+49 30 1111111', '+49 170 1111111'),
        ldapEntry('g2', 'ben@example.com', 'Ben Example', 'Sales'),
    ]));

    // Only the selected rows are written.
    $result = $importer->applyPlan($stored['rows'], 'auto', 'signature_pro.html', false, [0]);
    // 2.1.1: the manual signature with the same address is deactivated (duplicate rule), never changed.
    assertSame(['created' => 1, 'updated' => 0, 'unchanged' => 0, 'skipped' => 0, 'tagged' => 0, 'replaced' => 1],
        array_diff_key($result, ['rule' => 1]));
    assertSame(0, (int)$db->querySingle("SELECT is_active FROM user_signatures WHERE source = 'manual'"));
    assertSame(1, (int)$db->querySingle("SELECT COUNT(*) FROM user_signatures WHERE source = 'ldap'"));
    $row = $db->querySingle("SELECT * FROM user_signatures WHERE source = 'ldap'", true);
    assertSame('Anna Example', $row['name']);
    assertSame('signature_pro.html', $row['template']);
    assertSame('g1', $row['ldap_key']);
    assertSame('+49 170 1111111', $row['mobile']);
    assertSame($anna, (int)$row['user_id']);

    // Same data again: unchanged. Changed title: update, template kept unless asked.
    $again = ldapRowsByEmail($importer->evaluate($stored['rows'], 'auto', '', false)['rows']);
    assertSame('unchanged', $again['anna@example.com']['action']);
    $changed = $importer->fetchRows(new FakeDirectory([ldapEntry('g1', 'anna@example.com', 'Anna Example', 'Lead Engineer', '+49 30 1111111', '+49 170 1111111')]));
    $result = $importer->applyPlan($changed['rows'], 'auto', 'signature_default.html', false, [0]);
    assertSame(1, $result['updated']);
    $row = $db->querySingle("SELECT * FROM user_signatures WHERE source = 'ldap'", true);
    assertSame('Lead Engineer', $row['role']);
    assertSame('signature_pro.html', $row['template'], 'template of existing signatures kept');
    $result = $importer->applyPlan($changed['rows'], 'auto', 'signature_default.html', true, [0]);
    assertSame(1, $result['updated']);
    assertSame('signature_default.html', $db->querySingle("SELECT template FROM user_signatures WHERE source = 'ldap'"));

    // The content of the manual signature is untouched; an unmapped mobile keeps the stored value.
    assertSame('Manual', $db->querySingle("SELECT name FROM user_signatures WHERE source = 'manual'"));
    $cfg['attr_mobile'] = '';
    $noMobile = (new LdapImporter($db, $cfg))->fetchRows(new FakeDirectory([ldapEntry('g1', 'anna@example.com', 'Anna Renamed', 'Lead Engineer', '+49 30 1111111')]));
    (new LdapImporter($db, $cfg))->applyPlan($noMobile['rows'], 'auto', '', false, [0]);
    $row = $db->querySingle("SELECT * FROM user_signatures WHERE source = 'ldap'", true);
    assertSame('Anna Renamed', $row['name']);
    assertSame('+49 170 1111111', $row['mobile'], 'unmapped mobile kept');
}

function test_ldap_apply_plan_tags_and_skips(): void
{
    global $db;
    [$cfg, $anna] = ldapTestSetup();
    $db->exec("INSERT INTO signature_tags (name, color) VALUES ('Directory', 'teal')");
    $tag = (int)$db->lastInsertRowID();
    $importer = new LdapImporter($db, $cfg);
    $stored = $importer->fetchRows(new FakeDirectory([
        ldapEntry('g1', 'anna@example.com', 'Anna'),
        ldapEntry('g2', 'nobody@example.com', 'Nobody'),
        ldapEntry('g3', 'bad', 'Bad'),
    ]));
    $result = $importer->applyPlan($stored['rows'], 'auto', '', false, [0, 1, 2, 99], $tag);
    assertSame(['created' => 1, 'updated' => 0, 'unchanged' => 0, 'skipped' => 2, 'tagged' => 1, 'replaced' => 0], array_diff_key($result, ['rule' => 1]));
    assertSame(1, (int)$db->querySingle("SELECT COUNT(*) FROM signature_tag_map WHERE tag_id = $tag"));
    // Unchanged rows get the tag, too (once).
    $result = $importer->applyPlan($stored['rows'], 'auto', '', false, [0], $tag);
    assertSame(1, $result['unchanged']);
    assertSame(0, $result['tagged'], 'already tagged');
    assertSame($anna, (int)$db->querySingle("SELECT user_id FROM user_signatures WHERE source = 'ldap'"));
}

function test_ldap_config_input_checks(): void
{
    $base = ['preset' => 'custom', 'host' => 'dc01.example.com', 'port' => '636', 'encryption' => 'ldaps', 'verify_cert' => '1',
             'bind_dn' => 'svc@example.com', 'bind_pass' => 'secret', 'base_dn' => 'DC=example,DC=com',
             'user_filter' => '(objectClass=person)', 'attr_username' => 'uid', 'attr_email' => 'mail', 'attr_name' => 'cn',
             'attr_id' => 'entryUUID', 'attr_role' => '', 'attr_phone' => '', 'attr_mobile' => '', 'attr_custom' => ''];
    [$cfg, $errors] = LdapConfig::fromInput($base, '');
    assertSame([], $errors);
    assertSame('secret', $cfg['bind_pass']);

    foreach ([
        'host'        => 'ldaps://dc01.example.com',
        'port'        => '70000',
        'base_dn'     => '',
        'user_filter' => 'objectClass=person',
        'attr_email'  => 'mail)(x',
        'ca_file'     => '../../etc/passwd',
    ] as $field => $bad) {
        [, $errors] = LdapConfig::fromInput([$field => $bad] + $base, '');
        assertSame(1, count($errors), $field . ' refused');
    }
    assertFalse(LdapConfig::isValidFilter('(a=b))('));
    assertTrue(LdapConfig::isValidFilter('(&(a=b)(c=\\29))'));

    // The stored password never follows a changed server.
    $stored = LdapConfig::fromInput($base, '')[0];
    [$cfg, $errors] = LdapConfig::fromInput(['host' => 'evil.example.net', 'bind_pass' => ''] + $base, 'secret', $stored);
    assertSame('', $cfg['bind_pass']);
    assertSame(1, count($errors));
    [$cfg, $errors] = LdapConfig::fromInput(['bind_pass' => ''] + $base, 'secret', $stored);
    assertSame('secret', $cfg['bind_pass'], 'same server keeps the password');
    assertSame([], $errors);
}

function test_ldap_preview_store(): void
{
    $plan = ['rows' => [['idx' => 0, 'name' => 'Anna']], 'truncated' => false];
    $token = LdapPreviewStore::save($plan, 7);
    $path = LdapPreviewStore::path($token);
    assertTrue(preg_match('/^[a-f0-9]{32}$/', $token) === 1, 'random token');
    assertSame(0600, fileperms($path) & 0777, 'file only readable by the server');
    assertSame($plan, LdapPreviewStore::load($token, 7));
    assertSame(null, LdapPreviewStore::load($token, 8), 'another administrator');
    assertTrue(is_file($path), 'a foreign request does not delete the preview');
    assertSame(null, LdapPreviewStore::path('../../secret.key'));
    assertSame(null, LdapPreviewStore::path(strtoupper($token)));
    assertSame(null, LdapPreviewStore::load('../' . $token, 7));

    // Expired previews are refused and removed.
    $data = json_decode((string)file_get_contents($path), true);
    $data['created'] = time() - LdapPreviewStore::LIFETIME - 1;
    file_put_contents($path, json_encode($data));
    assertSame(null, LdapPreviewStore::load($token, 7));
    assertFalse(is_file($path), 'expired preview removed');

    $token = LdapPreviewStore::save($plan, 7);
    LdapPreviewStore::delete($token);
    assertFalse(is_file((string)LdapPreviewStore::path($token)));
    $a = LdapPreviewStore::save($plan, 7);
    $b = LdapPreviewStore::save($plan, 8);
    LdapPreviewStore::purge();
    assertTrue(is_file((string)LdapPreviewStore::path($a)), 'fresh previews kept');
    LdapPreviewStore::purge(true);
    assertFalse(is_file((string)LdapPreviewStore::path($a)) || is_file((string)LdapPreviewStore::path($b)), 'all removed');
}
