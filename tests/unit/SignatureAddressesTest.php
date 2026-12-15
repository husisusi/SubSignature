<?php
/**
 * Email address rules (2.1.1): users may only use their own address, the
 * duplicate rule (deactivate older / only warn) in its helpers, the CSV import,
 * the LDAP import and the scheduled LDAP import, the status counts, and the
 * review fixes of the scheduled import (brake counts creations, key-only
 * updates, returning entries whose address is taken, control characters).
 */

require_once __DIR__ . '/../../public_html/includes/csv_import.php';
require_once __DIR__ . '/../../public_html/includes/tag_picker.php';

// The tag picker asks the session role (includes/config.php is not loaded in unit tests).
if (!function_exists('isStaff')) {
    function isStaff(): bool
    {
        return false;
    }
}
require_once __DIR__ . '/../../public_html/includes/ldap_schedule.php';

/** Fresh signatures + users for one test: [staff id, user with address, user without address, other user]. */
function addrSetup(): array
{
    global $db;
    $db->exec('DELETE FROM signature_tag_map');
    $db->exec('DELETE FROM user_signatures');
    $db->exec("DELETE FROM users WHERE username IN ('addr_staff', 'addr_user', 'addr_nomail', 'addr_other')");
    $ins = $db->prepare('INSERT INTO users (username, password_hash, email, role, is_active) VALUES (?, ?, ?, ?, 1)');
    $ids = [];
    foreach ([['addr_staff', 'staff@example.com', 'technician'], ['addr_user', 'User@Example.com', 'user'],
              ['addr_nomail', '', 'user'], ['addr_other', 'other@example.com', 'user']] as $u) {
        $ins->bindValue(1, $u[0]);
        $ins->bindValue(2, 'x');
        $ins->bindValue(3, $u[1]);
        $ins->bindValue(4, $u[2]);
        $ins->execute();
        $ins->reset();
        $ids[] = (int)$db->lastInsertRowID();
    }
    setSetting($db, 'signature_own_address_only', '1');
    setSetting($db, 'signature_duplicate_policy', 'deactivate');
    return $ids;
}

function addrSig(int $userId, string $email, int $active = 1, string $source = 'manual'): int
{
    global $db;
    $st = $db->prepare("INSERT INTO user_signatures (user_id, name, email, template, source, is_active) VALUES (?, 'N', ?, 'signature_default.html', ?, ?)");
    $st->bindValue(1, $userId, SQLITE3_INTEGER);
    $st->bindValue(2, $email);
    $st->bindValue(3, $source);
    $st->bindValue(4, $active, SQLITE3_INTEGER);
    $st->execute();
    return (int)$db->lastInsertRowID();
}

function addrActive(int $id): int
{
    global $db;
    return (int)$db->querySingle('SELECT COALESCE(is_active, 1) FROM user_signatures WHERE id = ' . $id);
}

function test_address_own_rule(): void
{
    global $db;
    [$staff, $user, $nomail] = addrSetup();
    assertSame('', signatureAddressError($db, $user, false, 'user@example.com'), 'own address, other capitals');
    assertSame('', signatureAddressError($db, $user, false, ' USER@EXAMPLE.COM'));
    assertContains('own account', signatureAddressError($db, $user, false, 'boss@example.com'));
    assertContains('no email address', signatureAddressError($db, $nomail, false, 'any@example.com'));
    assertSame('', signatureAddressError($db, $staff, true, 'boss@example.com'), 'staff may use any address');
    setSetting($db, 'signature_own_address_only', '0');
    assertSame('', signatureAddressError($db, $user, false, 'boss@example.com'), 'rule off');
    assertTrue(sameAddress('A@Example.COM', 'a@example.com'));
    assertFalse(sameAddress('a@example.com', 'b@example.com'));
}

function test_address_duplicate_rule(): void
{
    global $db;
    [, $user, , $other] = addrSetup();
    $old = addrSig($user, 'user@example.com');
    $oldOther = addrSig($other, 'USER@example.com', 1, 'ldap');
    $inactive = addrSig($user, 'user@example.com', 0);
    $unrelated = addrSig($user, 'else@example.com');
    $db->exec('UPDATE user_signatures SET ldap_auto_off = 1 WHERE id = ' . $oldOther);
    $new = addrSig($user, 'user@example.com');

    // Only warn: nothing changes, the number is reported.
    $r = applyAddressRule($db, 'user@example.com', $new, ADDRESS_POLICY_WARN);
    assertSame(2, $r['others']);
    assertSame(0, $r['deactivated']);
    assertSame(1, addrActive($old));
    assertContains('2', addressRuleMessage($r));

    $counts = addressHealthCounts($db);
    assertSame(1, $counts['duplicates'], 'one address used by several active signatures');

    // Deactivate (default): the others with this address, never the new one, never others.
    $r = applyAddressRule($db, 'User@Example.com', $new);
    assertSame(2, $r['deactivated']);
    assertSame([$old, $oldOther], $r['ids']);
    assertSame(0, addrActive($old));
    assertSame(0, addrActive($oldOther));
    assertSame(0, (int)$db->querySingle('SELECT ldap_auto_off FROM user_signatures WHERE id = ' . $oldOther), 'replaced: never switched on again by the LDAP schedule');
    assertSame(1, addrActive($new));
    assertSame(1, addrActive($unrelated));
    assertSame(0, addrActive($inactive));
    assertSame(5, (int)$db->querySingle('SELECT COUNT(*) FROM user_signatures'), 'nothing deleted');
    assertContains('deactivated: 2', addressRuleMessage($r));
    assertSame('', addressRuleMessage(applyAddressRule($db, 'user@example.com', $new)));
    assertSame(0, addressHealthCounts($db)['duplicates']);

    $total = addressRuleAdd(addressRuleAdd([], $r), ['others' => 1, 'deactivated' => 1, 'ids' => [99]]);
    assertSame(3, $total['deactivated']);
    assertSame([$old, $oldOther, 99], $total['ids']);
}

function test_address_foreign_count(): void
{
    global $db;
    [$staff, $user, $nomail, $other] = addrSetup();
    addrSig($user, 'USER@example.com');           // own address (other capitals)
    addrSig($user, 'boss@example.com');           // foreign
    addrSig($user, 'boss2@example.com', 0);       // foreign but inactive
    addrSig($nomail, 'x@example.com');            // account without address
    addrSig($staff, 'anything@example.com');      // staff: not counted
    assertSame(2, addressHealthCounts($db)['foreign']);
}

function test_address_csv_preview_and_import(): void
{
    global $db;
    [$staff, $user, , $other] = addrSetup();
    $existing = addrSig($other, 'shared@example.com');
    $row = function (int $n, string $email) {
        return ['row' => $n, 'name' => 'Name ' . $n, 'role' => 'R', 'email' => $email, 'phone' => '+49 30 1', 'mobile' => '', 'custom' => '',
                'errors' => [], 'is_valid' => true];
    };
    $parsed = ['rows' => [$row(1, 'user@example.com'), $row(2, 'boss@example.com'), $row(3, 'USER@example.com')], 'valid' => 3, 'error' => '', 'notice' => ''];

    // A user: rows with another address are errors; the own address twice: note.
    $checked = csvCheckAddresses($db, $parsed, $user, false);
    assertSame(2, $checked['valid']);
    assertFalse($checked['rows'][1]['is_valid']);
    assertContains('own account', implode(' ', $checked['rows'][1]['errors']));
    assertContains('more than once', implode(' ', $checked['rows'][0]['notes']));

    // Staff: every address; an address in use gets a note.
    $staffRows = ['rows' => [$row(1, 'shared@example.com'), $row(2, 'new@example.com')], 'valid' => 2, 'error' => '', 'notice' => ''];
    $checked = csvCheckAddresses($db, $staffRows, $staff, true);
    assertSame(2, $checked['valid']);
    assertContains('will be deactivated', implode(' ', $checked['rows'][0]['notes']));
    assertSame(1, $checked['replaces']);

    // Import as the user: the foreign row is refused even if it reached the import.
    $import = ['user_id' => $user, 'template' => '', 'tag' => [], 'rows' => [$row(1, 'user@example.com'), $row(2, 'boss@example.com'), $row(3, 'user@example.com')]];
    $result = runCsvImport($db, $import, $user, false);
    assertSame(2, $result['imported']);
    assertSame(1, $result['failed']);
    assertSame(0, (int)$db->querySingle("SELECT COUNT(*) FROM user_signatures WHERE email = 'boss@example.com'"));
    // Two rows with one address: the last one stays active.
    $ids = [];
    $res = $db->query("SELECT id, is_active FROM user_signatures WHERE email = 'user@example.com' ORDER BY id");
    while ($r = $res->fetchArray(SQLITE3_ASSOC)) {
        $ids[] = (int)$r['is_active'];
    }
    assertSame([0, 1], $ids);

    // Import by staff replaces the existing signature of another account.
    $result = runCsvImport($db, ['user_id' => $staff, 'template' => '', 'tag' => [], 'rows' => [$row(1, 'shared@example.com')]], $staff, true);
    assertSame(1, $result['rule']['deactivated']);
    assertSame(0, addrActive($existing));
}

function test_address_ldap_import(): void
{
    global $db;
    [$cfg, $anna, $ben] = ldapTestSetup();
    setSetting($db, 'signature_duplicate_policy', 'deactivate');
    $manual = addrSig($anna, 'ANNA@example.com');
    $importer = new LdapImporter($db, $cfg);
    $rows = $importer->fetchRows(new FakeDirectory([ldapEntry('g1', 'anna@example.com', 'Anna'), ldapEntry('g2', 'ben@example.com', 'Ben')]))['rows'];

    $ev = ldapRowsByEmail($importer->evaluate($rows, 'auto', '', false)['rows']);
    assertSame(1, $ev['anna@example.com']['dup']);
    assertContains('will be deactivated', $ev['anna@example.com']['note']);
    assertSame('', $ev['ben@example.com']['note']);

    setSetting($db, 'signature_duplicate_policy', 'warn');
    $ev = ldapRowsByEmail($importer->evaluate($rows, 'auto', '', false)['rows']);
    assertNotContains('deactivated', $ev['anna@example.com']['note']);
    setSetting($db, 'signature_duplicate_policy', 'deactivate');

    $result = $importer->applyPlan($rows, 'auto', '', false, [0, 1]);
    assertSame(1, $result['replaced']);
    assertSame(0, addrActive($manual));

    // An update that keeps the address does not deactivate a later manual signature.
    $later = addrSig($anna, 'anna@example.com');
    $changed = $importer->fetchRows(new FakeDirectory([ldapEntry('g1', 'anna@example.com', 'Anna Renamed')]))['rows'];
    $result = $importer->applyPlan($changed, 'auto', '', false, [0]);
    assertSame(1, $result['updated']);
    assertSame(0, $result['replaced']);
    assertSame(1, addrActive($later));

    // Only the directory ID added to an old signature: an update, but "key only".
    $db->exec("UPDATE user_signatures SET ldap_key = NULL WHERE ldap_key = 'g2'");
    $ev = ldapRowsByEmail($importer->evaluate($rows, 'auto', '', false)['rows']);
    assertSame('update', $ev['ben@example.com']['action']);
    assertTrue($ev['ben@example.com']['key_only']);
    assertFalse($ev['anna@example.com']['key_only']);
}

function test_address_scheduled_import_review(): void
{
    global $db;
    [$ldapCfg, $anna] = ldapTestSetup();
    setSetting($db, 'signature_duplicate_policy', 'deactivate');
    $entries = [];
    for ($i = 1; $i <= 10; $i++) {
        $entries[] = ldapEntry('k' . $i, "p$i@example.com", "Person $i");
    }
    $cfg = ['enabled' => true, 'interval' => 24, 'target' => (string)$anna, 'template' => '',
            'create_new' => true, 'deactivate' => true, 'brake' => 20];
    LdapSchedule::run($db, new FakeDirectory($entries), $ldapCfg, $cfg);

    // Creations count for the brake: 4 new on 10 existing = 40 % > 20 %.
    $more = $entries;
    for ($i = 11; $i <= 14; $i++) {
        $more[] = ldapEntry('k' . $i, "p$i@example.com", "Person $i");
    }
    $r = LdapSchedule::run($db, new FakeDirectory($more), $ldapCfg, $cfg);
    assertSame('blocked', $r['status']);
    assertSame(4, $r['brake']['changes']);
    assertSame(10, (int)$db->querySingle("SELECT COUNT(*) FROM user_signatures WHERE source = 'ldap'"));

    // Only adding the directory ID to old signatures is not a change for the brake.
    $db->exec("UPDATE user_signatures SET ldap_key = NULL WHERE source = 'ldap'");
    $r = LdapSchedule::run($db, new FakeDirectory($entries), $ldapCfg, $cfg);
    assertSame('ok', $r['status']);
    assertSame(10, $r['counts']['updated']);
    assertSame(0, $r['brake']['changes']);

    // A new signature replaces a manual one with the same address; counted for the brake.
    $manual = addrSig($anna, 'p11@example.com');
    $r = LdapSchedule::run($db, new FakeDirectory(array_merge($entries, [ldapEntry('k11', 'p11@example.com', 'Person 11')])), $ldapCfg, $cfg);
    assertSame('ok', $r['status']);
    assertSame(2, $r['brake']['changes'], '1 new + 1 replaced');
    assertSame(1, $r['counts']['replaced']);
    assertSame(0, addrActive($manual));

    // k11 leaves (deactivated); a manual signature takes its address; k11 returns:
    // not switched on again while the address is in use.
    LdapSchedule::run($db, new FakeDirectory($entries), $ldapCfg, $cfg);
    $k11 = (int)$db->querySingle("SELECT id FROM user_signatures WHERE ldap_key = 'k11'");
    assertSame(0, addrActive($k11));
    $newManual = addrSig($anna, 'p11@example.com');
    $r = LdapSchedule::run($db, new FakeDirectory(array_merge($entries, [ldapEntry('k11', 'p11@example.com', 'Person 11')])), $ldapCfg, $cfg);
    assertSame(0, $r['counts']['reactivated']);
    assertSame(1, $r['counts']['not_reactivated']);
    assertSame(0, addrActive($k11));
    assertSame(1, addrActive($newManual));
    assertContains('not reactivated', LdapSchedule::describe($r));

    // Error texts of the server: no control characters (terminal escapes), at most 300 characters.
    $dirty = LdapSchedule::cleanDetail("bad\x1b[31mred\x07\r\nline \xc2\x9b2J" . str_repeat('x', 400));
    assertFalse((bool)preg_match('/[\x00-\x1F\x7F]/', $dirty), 'no C0 controls');
    assertFalse((bool)preg_match('/[\x{0080}-\x{009F}]/u', $dirty), 'no C1 controls');
    assertTrue(mb_strlen($dirty, 'UTF-8') <= 300);
    assertContains('red', $dirty);
}
