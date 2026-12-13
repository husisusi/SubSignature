<?php
/**
 * Scheduled LDAP import (LdapSchedule): settings checks, due time, what a run
 * creates / updates / ignores, deactivation of vanished entries and their
 * return, the safety brake, dry runs and the status texts. Uses the fake
 * directory of LdapImporterTest.php - no LDAP server, no network.
 */

require_once __DIR__ . '/../../public_html/includes/ldap_schedule.php';
require_once __DIR__ . '/../../tools/cli_guard.php';

/** Schedule settings for a test: on, fixed or automatic target, everything else default. */
function schedTestConfig(string $target, array $over = []): array
{
    return array_merge([
        'enabled' => true, 'interval' => 24, 'target' => $target, 'template' => '',
        'create_new' => true, 'deactivate' => false, 'brake' => 20,
    ], $over);
}

/** id, active flag and auto-off flag of the signature with this directory key. */
function schedSig(string $key): ?array
{
    global $db;
    $st = $db->prepare('SELECT id, user_id, name, is_active, ldap_auto_off, source FROM user_signatures WHERE ldap_key = ?');
    $st->bindValue(1, $key);
    return $st->execute()->fetchArray(SQLITE3_ASSOC) ?: null;
}

function schedCount(string $where = '1'): int
{
    global $db;
    return (int)$db->querySingle('SELECT COUNT(*) FROM user_signatures WHERE ' . $where);
}

function test_ldap_schedule_settings_and_input(): void
{
    global $db;
    [$ldapCfg, $anna] = ldapTestSetup();
    foreach (['enabled', 'interval', 'target', 'template', 'create_new', 'deactivate', 'brake', 'enabled_at', 'last_run', 'last_result'] as $k) {
        $db->exec("DELETE FROM system_settings WHERE setting_key = 'ldap_sched_$k'");
    }
    $cfg = LdapSchedule::settings($db);
    assertSame(false, $cfg['enabled'], 'off by default');
    assertSame(24, $cfg['interval']);
    assertSame('auto', $cfg['target']);
    assertSame(true, $cfg['create_new']);
    assertSame(false, $cfg['deactivate'], 'deactivation is opt-in');
    assertSame(20, $cfg['brake']);

    // Switching on needs a stored LDAP connection.
    [$cfg, $errors] = LdapSchedule::fromInput($db, ['enabled' => '1', 'interval' => '6', 'brake' => '10', 'target' => 'auto'], $ldapCfg);
    assertSame(false, $cfg['enabled']);
    assertSame(1, count($errors));
    assertSame(6, $cfg['interval']);

    $ldapCfg['host'] = 'dc1.example.com';
    $ldapCfg['base_dn'] = 'dc=example,dc=com';
    [$cfg, $errors] = LdapSchedule::fromInput($db, ['enabled' => '1', 'interval' => '168', 'brake' => '0', 'target' => (string)$anna,
        'create_new' => '0', 'deactivate' => '1'], $ldapCfg);
    assertSame([], $errors);
    assertSame(true, $cfg['enabled']);
    assertSame(0, $cfg['brake'], '0 = brake off is allowed');
    assertSame((string)$anna, $cfg['target']);
    assertSame(false, $cfg['create_new']);
    assertSame(true, $cfg['deactivate']);

    // Values outside the lists are refused, the stored ones stay.
    [$bad, $errors] = LdapSchedule::fromInput($db, ['interval' => '2', 'brake' => '99', 'target' => '1 OR 1=1', 'template' => '../x.html'], $ldapCfg);
    assertSame(4, count($errors));
    assertSame(24, $bad['interval']);
    assertSame('auto', $bad['target']);
    assertSame('', $bad['template']);

    LdapSchedule::save($db, $cfg);
    $stored = LdapSchedule::settings($db);
    assertSame(true, $stored['enabled']);
    assertSame(168, $stored['interval']);
    assertTrue((int)getSetting($db, 'ldap_sched_enabled_at', '0') > 0, 'switch-on time noted');
    LdapSchedule::disable($db);
    assertSame(false, LdapSchedule::settings($db)['enabled']);
}

function test_ldap_schedule_is_due(): void
{
    $cfg = schedTestConfig('auto', ['interval' => 6]);
    $now = 1800000000;
    assertTrue(LdapSchedule::isDue($cfg, 0, $now), 'never ran');
    assertFalse(LdapSchedule::isDue($cfg, $now - 3600, $now));
    assertTrue(LdapSchedule::isDue($cfg, $now - 6 * 3600, $now));
    assertTrue(LdapSchedule::isDue($cfg, $now - 6 * 3600 + 120, $now), 'a cron job a little early still counts');
    assertFalse(LdapSchedule::isDue(['enabled' => false] + $cfg, 0, $now), 'off = never due');
}

function test_ldap_schedule_run_creates_updates_ignores(): void
{
    global $db;
    [$ldapCfg, $anna, $ben] = ldapTestSetup();
    // A manual signature with the same address is never touched.
    $db->exec("INSERT INTO user_signatures (user_id, name, email, source) VALUES ($anna, 'Manual Anna', 'anna@example.com', 'manual')");

    $dir = new FakeDirectory([
        ldapEntry('g1', 'anna@example.com', 'Anna Example', 'Engineer'),
        ldapEntry('g2', 'ben@example.com', 'Ben Example'),
        ldapEntry('g3', '', 'Meeting Room'),            // no email: ignored
        ldapEntry('g4', 'nobody@example.com', 'No Account'),
    ]);

    // New entries are not imported while "import new entries" is off.
    $r = LdapSchedule::run($db, $dir, $ldapCfg, schedTestConfig('auto', ['create_new' => false]));
    assertSame('ok', $r['status']);
    assertSame(0, $r['counts']['created']);
    assertSame(2, $r['counts']['new_ignored']);
    assertSame(1, $r['counts']['no_email']);
    assertSame(1, $r['counts']['skipped'], 'no account for nobody@');
    assertSame(0, schedCount("source = 'ldap'"));

    $r = LdapSchedule::run($db, $dir, $ldapCfg, schedTestConfig('auto'));
    assertSame(2, $r['counts']['created']);
    assertSame(4, $r['counts']['entries']);
    assertSame($ben, (int)schedSig('g2')['user_id'], 'auto target by email');

    // An existing directory signature is updated even with "import new" off.
    $dir2 = new FakeDirectory([
        ldapEntry('g1', 'anna@example.com', 'Anna Renamed', 'Engineer'),
        ldapEntry('g2', 'ben@example.com', 'Ben Example'),
        ldapEntry('g5', 'ben@example.com', 'Ben Duplicate Mail'),
    ]);
    $r = LdapSchedule::run($db, $dir2, $ldapCfg, schedTestConfig('auto', ['create_new' => false]));
    assertSame(1, $r['counts']['updated']);
    assertSame(1, $r['counts']['unchanged']);
    assertSame('Anna Renamed', schedSig('g1')['name']);
    assertSame(1, schedCount("source = 'manual' AND name = 'Manual Anna'"), 'manual signature untouched');
}

function test_ldap_schedule_deactivates_and_reactivates(): void
{
    global $db;
    [$ldapCfg, $anna] = ldapTestSetup();
    $all = new FakeDirectory([
        ldapEntry('g1', 'a1@example.com', 'One'),
        ldapEntry('g2', 'a2@example.com', 'Two'),
        ldapEntry('g3', 'a3@example.com', 'Three'),
    ]);
    $cfg = schedTestConfig((string)$anna, ['deactivate' => true]);
    LdapSchedule::run($db, $all, $ldapCfg, $cfg);
    assertSame(3, schedCount("source = 'ldap' AND is_active = 1"));

    // g3 left, g2 was switched off by hand.
    $db->exec("UPDATE user_signatures SET is_active = 0 WHERE ldap_key = 'g2'");
    $without3 = new FakeDirectory([ldapEntry('g1', 'a1@example.com', 'One'), ldapEntry('g2', 'a2@example.com', 'Two')]);

    $off = LdapSchedule::run($db, $without3, $ldapCfg, ['deactivate' => false] + $cfg);
    assertSame(0, $off['counts']['deactivated'], 'option off: nothing deactivated');

    $r = LdapSchedule::run($db, $without3, $ldapCfg, $cfg);
    assertSame(1, $r['counts']['deactivated']);
    assertSame(0, (int)schedSig('g3')['is_active']);
    assertSame(1, (int)schedSig('g3')['ldap_auto_off']);
    assertSame(1, schedCount("ldap_key = 'g3'"), 'deactivated, never deleted');

    // g3 comes back: switched on again. g2 (off by hand) stays off.
    $r = LdapSchedule::run($db, $all, $ldapCfg, $cfg);
    assertSame(1, $r['counts']['reactivated']);
    assertSame(1, (int)schedSig('g3')['is_active']);
    assertSame(0, (int)schedSig('g3')['ldap_auto_off']);
    assertSame(0, (int)schedSig('g2')['is_active'], 'a decision by hand is kept');

    // An entry still in the directory but now without email is not "gone".
    $noMail = new FakeDirectory([ldapEntry('g1', 'a1@example.com', 'One'), ldapEntry('g2', 'a2@example.com', 'Two'), ldapEntry('g3', '', 'Three')]);
    $r = LdapSchedule::run($db, $noMail, $ldapCfg, $cfg);
    assertSame(0, $r['counts']['deactivated']);
    assertSame(1, $r['counts']['no_email']);

    // Empty directory result: error, nothing changed.
    $r = LdapSchedule::run($db, new FakeDirectory([]), $ldapCfg, $cfg);
    assertSame('error', $r['status']);
    assertSame('empty_directory', $r['code']);
    assertSame(2, schedCount("source = 'ldap' AND is_active = 1"));
}

function test_ldap_schedule_safety_brake_and_dry_run(): void
{
    global $db;
    [$ldapCfg, $anna] = ldapTestSetup();
    $entries = [];
    for ($i = 1; $i <= 12; $i++) {
        $entries[] = ldapEntry('k' . $i, "p$i@example.com", "Person $i");
    }
    $cfg = schedTestConfig((string)$anna, ['deactivate' => true, 'brake' => 20]);
    LdapSchedule::run($db, new FakeDirectory($entries), $ldapCfg, $cfg);
    assertSame(12, schedCount("source = 'ldap' AND is_active = 1"));

    // A wrong filter returns only 2 of 12: 10 would be deactivated = 83 % > 20 %.
    $wrong = new FakeDirectory(array_slice($entries, 0, 2));
    $r = LdapSchedule::run($db, $wrong, $ldapCfg, $cfg);
    assertSame('blocked', $r['status']);
    assertSame('brake', $r['code']);
    assertSame(['changes' => 10, 'base' => 12, 'limit' => 20], $r['brake']);
    assertSame(12, schedCount("source = 'ldap' AND is_active = 1"), 'blocked: nothing written');
    assertTrue(strpos(LdapSchedule::describe($r), '10') !== false);

    // A preview that the brake would stop stays a preview (never "blocked").
    $r = LdapSchedule::run($db, $wrong, $ldapCfg, $cfg, ['dry_run' => true]);
    assertSame('dry_run', $r['status']);
    assertSame('brake', $r['code']);

    // Dry run: same numbers, nothing written.
    $r = LdapSchedule::run($db, $wrong, $ldapCfg, $cfg, ['dry_run' => true, 'ignore_brake' => true]);
    assertSame('dry_run', $r['status']);
    assertSame(10, $r['counts']['deactivated']);
    assertSame(12, schedCount("source = 'ldap' AND is_active = 1"));

    // Brake off (0) or explicitly overridden: written.
    $r = LdapSchedule::run($db, $wrong, $ldapCfg, $cfg, ['ignore_brake' => true]);
    assertSame('ok', $r['status']);
    assertSame(2, schedCount("source = 'ldap' AND is_active = 1"));

    // Within the limit (2 of 12 = 17 %): runs normally.
    LdapSchedule::run($db, new FakeDirectory($entries), $ldapCfg, $cfg);
    $r = LdapSchedule::run($db, new FakeDirectory(array_slice($entries, 0, 10)), $ldapCfg, $cfg);
    assertSame('ok', $r['status']);
    assertSame(2, $r['counts']['deactivated']);

    // Fewer than BRAKE_MIN_BASE directory signatures: no brake.
    [$ldapCfg, $anna] = ldapTestSetup();
    $cfg['target'] = (string)$anna;
    LdapSchedule::run($db, new FakeDirectory(array_slice($entries, 0, 5)), $ldapCfg, $cfg);
    $r = LdapSchedule::run($db, new FakeDirectory(array_slice($entries, 0, 1)), $ldapCfg, $cfg);
    assertSame('ok', $r['status']);
    assertSame(4, $r['counts']['deactivated']);
}

function test_ldap_schedule_target_scope(): void
{
    global $db;
    [$ldapCfg, $anna, $ben] = ldapTestSetup();
    LdapSchedule::run($db, new FakeDirectory([ldapEntry('b1', 'b1@example.com', 'For Ben')]), $ldapCfg, schedTestConfig((string)$ben));
    // A run for Anna never deactivates Ben's directory signatures.
    LdapSchedule::run($db, new FakeDirectory([ldapEntry('a1', 'a1@example.com', 'For Anna')]), $ldapCfg,
        schedTestConfig((string)$anna, ['deactivate' => true]));
    assertSame(1, (int)schedSig('b1')['is_active']);

    // A target that no longer exists: error, nothing written.
    $r = LdapSchedule::run($db, new FakeDirectory([ldapEntry('x', 'x@example.com', 'X')]), $ldapCfg, schedTestConfig('999999'));
    assertSame('error', $r['status']);
    assertSame('no_target', $r['code']);
    assertSame(null, schedSig('x'));
}

function test_ldap_schedule_status_and_health(): void
{
    global $db;
    [$ldapCfg, $anna] = ldapTestSetup();
    $now = time();
    LdapSchedule::save($db, schedTestConfig((string)$anna, ['interval' => 1]), LdapConfig::load($db));
    setSetting($db, 'ldap_sched_enabled_at', (string)$now);
    $db->exec("DELETE FROM system_settings WHERE setting_key IN ('ldap_sched_last_run', 'ldap_sched_last_result')");
    assertSame('ok', LdapSchedule::health($db, $now)[0], 'waiting for the first run');
    assertSame('warn', LdapSchedule::health($db, $now + 4 * 3600)[0], 'no run for long: cron job missing?');

    $r = LdapSchedule::run($db, new FakeDirectory([ldapEntry('s1', 's1@example.com', 'S')]), $ldapCfg, LdapSchedule::settings($db));
    LdapSchedule::record($db, $r, 'cron');
    $last = LdapSchedule::lastRun($db);
    assertSame('ok', $last['status']);
    assertSame('cron', $last['trigger']);
    assertSame(1, $last['counts']['created']);
    assertSame('ok', LdapSchedule::health($db, $now)[0]);

    $blocked = LdapSchedule::emptyResult($now);
    $blocked['status'] = 'blocked';
    $blocked['code'] = 'brake';
    $blocked['brake'] = ['changes' => 9, 'base' => 10, 'limit' => 20];
    LdapSchedule::record($db, $blocked, 'cron');
    assertSame('warn', LdapSchedule::health($db, $now)[0]);

    $dry = LdapSchedule::emptyResult($now + 10);
    $dry['status'] = 'dry_run';
    LdapSchedule::record($db, $dry, 'web');
    assertSame('blocked', LdapSchedule::lastRun($db)['status'], 'dry runs are not stored');

    LdapSchedule::disable($db);
    assertSame(['ok', 'off'], LdapSchedule::health($db, $now));

    $text = LdapSchedule::describe(['code' => '', 'counts' => ['entries' => 3, 'created' => 1, 'no_email' => 2]]);
    assertTrue(strpos($text, '3') !== false && strpos($text, '2') !== false);
}

function test_ldap_schedule_config_approval(): void
{
    global $db;
    [$ldapCfg] = ldapTestSetup();
    $ldapCfg['host'] = 'dc1.example.com';
    $ldapCfg['base_dn'] = 'dc=example,dc=com';
    $db->exec("DELETE FROM system_settings WHERE setting_key = 'ldap_sched_config_hash'");
    assertFalse(LdapSchedule::configApproved($db, $ldapCfg), 'nothing approved yet');

    LdapSchedule::save($db, schedTestConfig('auto'), $ldapCfg);
    assertTrue(LdapSchedule::configApproved($db, $ldapCfg), 'saving the schedule approves');

    // The password is not part of the approval (rotating it does not pause the schedule) ...
    $rotated = ['bind_pass' => 'new-secret'] + $ldapCfg;
    assertTrue(LdapSchedule::configApproved($db, $rotated));
    // ... but server, filter and mapping are.
    foreach (['host' => 'evil.example.net', 'port' => 389, 'encryption' => 'none', 'verify_cert' => false, 'bind_dn' => 'cn=x',
              'base_dn' => 'dc=other', 'user_filter' => '(objectClass=*)', 'attr_email' => 'otherMail', 'attr_id' => 'cn'] as $k => $v) {
        $changed = $ldapCfg;
        $changed[$k] = $v;
        assertFalse(LdapSchedule::configApproved($db, $changed), 'change of ' . $k . ' needs approval');
    }
    $text = LdapSchedule::describe(['code' => 'config_changed', 'counts' => []]);
    assertContains('administrator', $text);

    // Health: on + not approved = warning.
    setSetting($db, 'ldap_host', 'evil.example.net');
    setSetting($db, 'ldap_base_dn', 'dc=example,dc=com');
    assertSame('warn', LdapSchedule::health($db, time())[0]);
    LdapSchedule::approveConfig($db, LdapConfig::load($db));
    assertTrue(LdapSchedule::configApproved($db, LdapConfig::load($db)));
    LdapSchedule::disable($db);
    $db->exec("DELETE FROM system_settings WHERE setting_key IN ('ldap_host', 'ldap_base_dn')");
}

function test_cli_guard_user(): void
{
    assertContains('root', subsigCliUserProblem(0, null), 'root refused');
    assertContains('root', subsigCliUserProblem(0, 0), 'root refused even when it owns the database');
    assertContains('owner of the database', subsigCliUserProblem(1000, 33));
    assertSame('', subsigCliUserProblem(33, 33), 'web server user = owner');
    assertSame('', subsigCliUserProblem(33, null), 'no database yet');
}

/** A directory that cannot be reached (connection error). */
final class UnreachableDirectory implements LdapClientInterface
{
    public function search(string $baseDn, string $filter, array $attributes, int $limit = 0): array
    {
        throw new RuntimeException('Cannot contact LDAP server');
    }
}

function test_ldap_schedule_execute_records_real_runs_only(): void
{
    global $db;
    [, $anna] = ldapTestSetup();
    setSetting($db, 'ldap_host', 'dc1.example.com');
    setSetting($db, 'ldap_base_dn', 'dc=example,dc=com');
    LdapSchedule::save($db, schedTestConfig((string)$anna), LdapConfig::load($db));
    $db->exec("DELETE FROM system_settings WHERE setting_key IN ('ldap_sched_last_run', 'ldap_sched_last_result')");
    $events = function () use ($db): int {
        return (int)$db->querySingle("SELECT COUNT(*) FROM security_events WHERE event_type LIKE 'LDAP_SCHEDULE_%'");
    };
    $before = $events();

    // Preview against an unreachable server: reported, but never recorded or logged
    // (it would replace the status of the last real run). Found by the CI run.
    $r = LdapSchedule::execute($db, 'web', ['dry_run' => true], null, new UnreachableDirectory());
    assertSame('error', $r['status']);
    assertSame('exception', $r['code']);
    assertSame(0, LdapSchedule::lastRun($db)['started'], 'preview not recorded');
    assertSame($before, $events(), 'preview not logged');

    // A preview that works is not recorded either.
    $r = LdapSchedule::execute($db, 'web', ['dry_run' => true], null, new FakeDirectory([ldapEntry('e1', 'e1@example.com', 'E')]));
    assertSame('dry_run', $r['status']);
    assertSame(0, LdapSchedule::lastRun($db)['started']);
    assertSame(null, schedSig('e1'));

    // A real run with the same error is recorded and logged.
    $r = LdapSchedule::execute($db, 'cron', [], null, new UnreachableDirectory());
    assertSame('exception', LdapSchedule::lastRun($db)['code']);
    assertSame('cron', LdapSchedule::lastRun($db)['trigger']);
    assertSame($before + 1, $events());

    // A real run that works: recorded, signature written.
    $r = LdapSchedule::execute($db, 'cron', [], null, new FakeDirectory([ldapEntry('e1', 'e1@example.com', 'E')]));
    assertSame('ok', LdapSchedule::lastRun($db)['status']);
    assertSame(1, (int)schedSig('e1')['is_active']);

    LdapSchedule::disable($db);
    $db->exec("DELETE FROM system_settings WHERE setting_key IN ('ldap_host', 'ldap_base_dn')");
}
