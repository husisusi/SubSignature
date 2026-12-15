<?php
/**
 * includes/ldap_schedule.php - scheduled LDAP import (2.1).
 *
 * The same import as admin_ldap.php, but without a person in front of it:
 * a cron job calls tools/ldap_sync.php (for example every 15 minutes) and the
 * import runs when it is switched on and the chosen interval has passed.
 * An administrator can also start it by hand on the Settings page.
 *
 * What one run does (all in ONE transaction, all or nothing):
 *   - updates signatures that came from the directory (source = 'ldap')
 *   - creates signatures for new directory entries, only when "import new
 *     entries automatically" is on
 *   - entries without a valid email address are ignored
 *   - optional: deactivates (never deletes) signatures whose directory entry
 *     is gone, and switches them on again when the entry comes back
 *
 * Safety:
 *   - Only signatures with source = 'ldap' are touched; manual / CSV ones never.
 *   - No user accounts are created or changed.
 *   - Safety brake: when a run would update or deactivate more than the chosen
 *     share of the existing directory signatures (typical for a wrong filter or
 *     attribute mapping), nothing is written and the run is reported as blocked.
 *   - An empty or cut-off directory result never deactivates anything.
 *   - Administrator approval: technicians may edit the LDAP settings, but the
 *     schedule is an administrator feature. A fingerprint of the connection,
 *     filter and attribute mapping is stored when an administrator saves the
 *     schedule (or the LDAP settings). If anyone else changes them later, the
 *     schedule does not write anything until an administrator confirms.
 *   - One run at a time (file lock); every run is written to the security log.
 */

if (!defined('SUBSIG_BOOTSTRAPPED')) {
    http_response_code(404);
    exit;
}

require_once __DIR__ . '/LdapService.php';
require_once __DIR__ . '/LdapImporter.php';

final class LdapSchedule
{
    /** Allowed intervals in hours. */
    public const INTERVALS = [1, 6, 12, 24, 168];

    /** Allowed safety brake limits in percent (0 = off). */
    public const BRAKES = [0, 10, 20, 30, 50];

    /** The brake only applies from this many existing directory signatures on. */
    public const BRAKE_MIN_BASE = 10;

    /** A cron job a few minutes early still counts as on time. */
    private const DUE_SLACK = 300;

    public const STATUS_OK      = 'ok';
    public const STATUS_DRY_RUN = 'dry_run';
    public const STATUS_BLOCKED = 'blocked';
    public const STATUS_ERROR   = 'error';

    /** Settings keys (system_settings, prefix "ldap_sched_"). */
    private const SETTINGS = [
        'enabled'     => '0',
        'interval'    => '24',
        'target'      => 'auto',
        'template'    => '',
        'create_new'  => '1',
        'deactivate'  => '0',
        'brake'       => '20',
    ];

    // -----------------------------------------------------------------
    // Settings
    // -----------------------------------------------------------------

    /** The stored settings with their types. */
    public static function settings($db): array
    {
        $raw = [];
        foreach (self::SETTINGS as $key => $default) {
            $raw[$key] = getSetting($db, 'ldap_sched_' . $key, $default);
        }
        $interval = (int)$raw['interval'];
        $brake = (int)$raw['brake'];
        return [
            'enabled'    => $raw['enabled'] === '1',
            'interval'   => in_array($interval, self::INTERVALS, true) ? $interval : 24,
            'target'     => $raw['target'] === 'auto' || preg_match('/^[1-9]\d{0,9}$/', $raw['target']) ? $raw['target'] : 'auto',
            'template'   => isValidTemplateName($raw['template']) ? $raw['template'] : '',
            'create_new' => $raw['create_new'] === '1',
            'deactivate' => $raw['deactivate'] === '1',
            'brake'      => in_array($brake, self::BRAKES, true) ? $brake : 20,
        ];
    }

    /**
     * Validates the posted form. Returns [settings, errors]. A value that is not
     * allowed is reported and the stored one is kept.
     *
     * @param array $ldapCfg the LDAP configuration (switching on needs a connection)
     */
    public static function fromInput($db, array $in, array $ldapCfg): array
    {
        $cfg = self::settings($db);
        $errors = [];

        $interval = (int)($in['interval'] ?? 0);
        if (in_array($interval, self::INTERVALS, true)) {
            $cfg['interval'] = $interval;
        } else {
            $errors[] = t('Please choose an interval from the list.');
        }

        $brake = filter_var($in['brake'] ?? '', FILTER_VALIDATE_INT);
        if ($brake !== false && in_array($brake, self::BRAKES, true)) {
            $cfg['brake'] = $brake;
        } else {
            $errors[] = t('Please choose a safety brake value from the list.');
        }

        $target = (string)($in['target'] ?? '');
        if ($target === LdapImporter::TARGET_AUTO || (new LdapImporter($db, $ldapCfg))->normalizeTarget($target) !== null) {
            $cfg['target'] = $target;
        } else {
            $errors[] = t('The selected user does not exist or is not active.');
        }

        $template = (string)($in['template'] ?? '');
        if ($template === '' || (isValidTemplateName($template) && in_array($template, listSignatureTemplates(), true))) {
            $cfg['template'] = $template;
        } else {
            $errors[] = t('Template not found!');
        }

        $cfg['create_new'] = ($in['create_new'] ?? '') === '1';
        $cfg['deactivate'] = ($in['deactivate'] ?? '') === '1';

        $wantOn = ($in['enabled'] ?? '') === '1';
        if ($wantOn && !self::ldapReady($ldapCfg)) {
            $errors[] = t('Please save the LDAP connection settings first (LDAP Import page).');
            $wantOn = false;
        }
        $cfg['enabled'] = $wantOn;

        return [$cfg, $errors];
    }

    /**
     * Stores the schedule. Only administrators can call this (Settings page), so
     * saving also approves the LDAP settings as they are now.
     */
    public static function save($db, array $cfg, ?array $ldapCfg = null): void
    {
        $wasOn = getSetting($db, 'ldap_sched_enabled', '0') === '1';
        if ($ldapCfg !== null) {
            self::approveConfig($db, $ldapCfg);
        }
        foreach (self::SETTINGS as $key => $default) {
            $value = $cfg[$key] ?? $default;
            setSetting($db, 'ldap_sched_' . $key, is_bool($value) ? ($value ? '1' : '0') : (string)$value);
        }
        // Start of the waiting time for "overdue" in the health check.
        if ($cfg['enabled'] && !$wasOn) {
            setSetting($db, 'ldap_sched_enabled_at', (string)time());
        }
    }

    /** Switches the schedule off (e.g. when the LDAP configuration is deleted). */
    public static function disable($db): void
    {
        setSetting($db, 'ldap_sched_enabled', '0');
    }

    /** True when host and base DN are stored. */
    public static function ldapReady(array $ldapCfg): bool
    {
        return trim((string)($ldapCfg['host'] ?? '')) !== '' && trim((string)($ldapCfg['base_dn'] ?? '')) !== '';
    }

    /** LDAP settings that decide WHICH server is asked and WHAT is imported (not the password). */
    private const APPROVED_KEYS = [
        'host', 'port', 'encryption', 'verify_cert', 'ca_file', 'bind_dn', 'base_dn', 'user_filter',
        'attr_username', 'attr_email', 'attr_name', 'attr_role', 'attr_phone', 'attr_mobile', 'attr_custom', 'attr_id',
    ];

    /** Fingerprint of the approved LDAP settings. */
    public static function configFingerprint(array $ldapCfg): string
    {
        $values = [];
        foreach (self::APPROVED_KEYS as $key) {
            $value = $ldapCfg[$key] ?? '';
            $values[$key] = is_bool($value) ? ($value ? '1' : '0') : (string)$value;
        }
        return hash('sha256', (string)json_encode($values));
    }

    /** Marks the current LDAP settings as approved by an administrator. */
    public static function approveConfig($db, array $ldapCfg): void
    {
        setSetting($db, 'ldap_sched_config_hash', self::configFingerprint($ldapCfg));
    }

    /** True when the LDAP settings are the ones an administrator approved. */
    public static function configApproved($db, array $ldapCfg): bool
    {
        $stored = getSetting($db, 'ldap_sched_config_hash', '');
        return $stored !== '' && hash_equals($stored, self::configFingerprint($ldapCfg));
    }

    // -----------------------------------------------------------------
    // Status of the last run
    // -----------------------------------------------------------------

    /** The last recorded run: started (unix time, 0 = never), status, code, detail, counts, brake. */
    public static function lastRun($db): array
    {
        $data = json_decode(getSetting($db, 'ldap_sched_last_result', ''), true);
        $data = is_array($data) ? $data : [];
        return [
            'started'  => (int)getSetting($db, 'ldap_sched_last_run', '0'),
            'status'   => (string)($data['status'] ?? ''),
            'code'     => (string)($data['code'] ?? ''),
            'detail'   => (string)($data['detail'] ?? ''),
            'counts'   => is_array($data['counts'] ?? null) ? $data['counts'] : [],
            'brake'    => is_array($data['brake'] ?? null) ? $data['brake'] : [],
            'trigger'  => (string)($data['trigger'] ?? ''),
            'duration' => (float)($data['duration'] ?? 0),
        ];
    }

    /** Stores a finished run (dry runs are never stored). */
    public static function record($db, array $result, string $trigger): void
    {
        if ($result['status'] === self::STATUS_DRY_RUN) {
            return;
        }
        setSetting($db, 'ldap_sched_last_run', (string)(int)$result['started']);
        setSetting($db, 'ldap_sched_last_result', (string)json_encode([
            'status'   => $result['status'],
            'code'     => $result['code'],
            'detail'   => self::cleanDetail((string)$result['detail']),
            'counts'   => $result['counts'],
            'brake'    => $result['brake'],
            'trigger'  => $trigger,
            'duration' => $result['duration'],
        ], JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE));
    }

    /** True when the schedule is on and the interval since the last run has passed. */
    public static function isDue(array $cfg, int $lastStarted, int $now): bool
    {
        if (!$cfg['enabled']) {
            return false;
        }
        return $lastStarted <= 0 || $now >= $lastStarted + $cfg['interval'] * 3600 - self::DUE_SLACK;
    }

    // -----------------------------------------------------------------
    // One run
    // -----------------------------------------------------------------

    /** An empty result (all counters at zero). */
    public static function emptyResult(int $started): array
    {
        return [
            'status' => self::STATUS_OK, 'code' => '', 'detail' => '', 'started' => $started, 'duration' => 0.0,
            'counts' => [
                'entries' => 0, 'created' => 0, 'updated' => 0, 'unchanged' => 0,
                'deactivated' => 0, 'reactivated' => 0, 'replaced' => 0, 'not_reactivated' => 0,
                'new_ignored' => 0, 'no_email' => 0, 'skipped' => 0,
            ],
            'brake' => ['changes' => 0, 'base' => 0, 'limit' => 0],
        ];
    }

    /**
     * Runs the import against a directory client. Testable without a server:
     * pass any LdapClientInterface.
     *
     * @param array $opts dry_run (bool): compute only; ignore_brake (bool): write even when the brake would stop it
     */
    public static function run($db, LdapClientInterface $client, array $ldapCfg, array $cfg, array $opts = []): array
    {
        $started = time();
        $t0 = microtime(true);
        $result = self::emptyResult($started);
        $result['brake']['limit'] = $cfg['brake'];
        $dryRun = !empty($opts['dry_run']);
        $ignoreBrake = !empty($opts['ignore_brake']);

        $importer = new LdapImporter($db, $ldapCfg);
        $target = $importer->normalizeTarget($cfg['target']);
        if ($target === null) {
            return self::fail($result, $t0, 'no_target');
        }

        // 1. Read the directory (outside the transaction: may take a while).
        $fetched = $importer->fetchRows($client);
        $rows = $fetched['rows'];
        $result['counts']['entries'] = count($rows);
        if (!$rows) {
            // Never read "no entries" as "everybody left": nothing is changed.
            return self::fail($result, $t0, 'empty_directory');
        }

        // Every key the directory still knows (also of rows that are skipped
        // for another reason - those entries did not leave the directory).
        $seen = [];
        foreach ($rows as $r) {
            if ($r['key'] !== '') {
                $seen[$r['key']] = true;
            }
        }

        $db->exec('BEGIN IMMEDIATE');
        try {
            // 2. Decide per entry (inside the transaction: the data cannot change meanwhile).
            $ev = $importer->evaluate($rows, $target, $cfg['template'], false);
            $deactivatesDuplicates = addressDuplicatePolicy($db) === ADDRESS_POLICY_DEACTIVATE;
            $selected = [];
            $creates = 0;
            $realUpdates = 0;     // updates that change data (not only the added directory ID)
            $replaces = 0;        // other signatures the duplicate rule would deactivate
            foreach ($ev['rows'] as $r) {
                switch ($r['action']) {
                    case LdapImporter::ACTION_CREATE:
                        if ($cfg['create_new']) {
                            $selected[] = $r['idx'];
                            $creates++;
                            $replaces += $deactivatesDuplicates ? (int)($r['dup'] ?? 0) : 0;
                        } else {
                            $result['counts']['new_ignored']++;
                        }
                        break;
                    case LdapImporter::ACTION_UPDATE:
                        $selected[] = $r['idx'];
                        if (empty($r['key_only'])) {
                            $realUpdates++;
                        }
                        $replaces += $deactivatesDuplicates ? (int)($r['dup'] ?? 0) : 0;
                        break;
                    case LdapImporter::ACTION_UNCHANGED:
                        $selected[] = $r['idx'];
                        break;
                    default:
                        if (($r['skip_code'] ?? '') === LdapImporter::SKIP_NO_EMAIL) {
                            $result['counts']['no_email']++;
                        } else {
                            $result['counts']['skipped']++;
                        }
                }
            }

            // 3. Directory signatures in scope: all, or those of the one target user.
            $scopeSql = $target === LdapImporter::TARGET_AUTO ? '' : ' AND user_id = ' . (int)$target;
            $toDeactivate = [];
            $toReactivate = [];
            $base = 0;
            // is_active may be NULL in rows from old versions: NULL counts as active everywhere.
            $res = $db->query("SELECT id, ldap_key, COALESCE(is_active, 1) AS is_active, ldap_auto_off, email FROM user_signatures
                               WHERE source = 'ldap' AND ldap_key IS NOT NULL AND ldap_key != ''" . $scopeSql);
            while ($s = $res->fetchArray(SQLITE3_ASSOC)) {
                $active = (int)$s['is_active'] === 1;
                if ($active) {
                    $base++;
                }
                $known = isset($seen[(string)$s['ldap_key']]);
                if ($active && !$known && $cfg['deactivate'] && !$fetched['truncated']) {
                    $toDeactivate[] = (int)$s['id'];
                } elseif (!$active && $known && (int)$s['ldap_auto_off'] === 1) {
                    $toReactivate[(int)$s['id']] = (string)$s['email'];
                }
            }
            if ($cfg['deactivate'] && $fetched['truncated']) {
                $result['code'] = 'truncated';   // reported, the rest of the run continues
            }

            // 4. Safety brake: share of existing directory signatures that would change.
            //    Counted: new signatures, real updates, deactivations of vanished
            //    entries and of duplicates (2.1.1 - a wrong filter can also CREATE
            //    many signatures). Not counted: only adding the directory ID to
            //    signatures imported before IDs existed.
            $updates = $ev['counts'][LdapImporter::ACTION_UPDATE];
            $changes = $creates + $realUpdates + count($toDeactivate) + $replaces;
            $result['brake'] = ['changes' => $changes, 'base' => $base, 'limit' => $cfg['brake']];
            $braked = $cfg['brake'] > 0 && $base >= self::BRAKE_MIN_BASE && $changes * 100 > $cfg['brake'] * $base;

            if ($dryRun || ($braked && !$ignoreBrake)) {
                $db->exec('ROLLBACK');
                $result['counts']['created'] = $cfg['create_new'] ? $ev['counts'][LdapImporter::ACTION_CREATE] : 0;
                $result['counts']['updated'] = $updates;
                $result['counts']['unchanged'] = $ev['counts'][LdapImporter::ACTION_UNCHANGED];
                $result['counts']['deactivated'] = count($toDeactivate);
                $result['counts']['reactivated'] = count($toReactivate);
                $result['counts']['replaced'] = $replaces;
                if ($braked && !$ignoreBrake) {
                    // A preview reports that the brake WOULD stop the run, but stays
                    // a preview: never recorded, never unlocks "Run anyway".
                    $result['code'] = 'brake';
                }
                $result['status'] = $dryRun ? self::STATUS_DRY_RUN : self::STATUS_BLOCKED;
                $result['duration'] = round(microtime(true) - $t0, 2);
                return $result;
            }

            // 5. Write: import, then (de)activation - one transaction.
            $written = $importer->writeEvaluated($ev['rows'], $cfg['template'], false, $selected);
            $result['counts']['created'] = $written['created'];
            $result['counts']['updated'] = $written['updated'];
            $result['counts']['unchanged'] = $written['unchanged'];
            $result['counts']['replaced'] = $written['replaced'];
            $result['rule_ids'] = $written['rule']['ids'];

            $off = $db->prepare("UPDATE user_signatures SET is_active = 0, ldap_auto_off = 1, updated_at = datetime('now')
                                 WHERE id = ? AND source = 'ldap' AND COALESCE(is_active, 1) <> 0");
            foreach ($toDeactivate as $id) {
                $off->bindValue(1, $id, SQLITE3_INTEGER);
                $off->execute();
                $result['counts']['deactivated'] += $db->changes();
                $off->reset();
            }
            // A returning entry is switched on again - unless its address is now
            // used by another active signature (2.1.1): then the newer one stays
            // and this one waits (ldap_auto_off stays 1).
            $on = $db->prepare("UPDATE user_signatures SET is_active = 1, ldap_auto_off = 0, updated_at = datetime('now')
                                WHERE id = ? AND source = 'ldap' AND COALESCE(is_active, 1) = 0 AND ldap_auto_off = 1");
            foreach ($toReactivate as $id => $email) {
                if (activeSignaturesWithAddress($db, $email, [$id])) {
                    $result['counts']['not_reactivated']++;
                    continue;
                }
                $on->bindValue(1, $id, SQLITE3_INTEGER);
                $on->execute();
                $result['counts']['reactivated'] += $db->changes();
                $on->reset();
            }

            $db->exec('COMMIT');
        } catch (Exception $e) {
            $db->exec('ROLLBACK');
            throw $e;
        }

        $result['duration'] = round(microtime(true) - $t0, 2);
        return $result;
    }

    private static function fail(array $result, float $t0, string $code, string $detail = ''): array
    {
        $result['status'] = self::STATUS_ERROR;
        $result['code'] = $code;
        $result['detail'] = self::cleanDetail($detail);
        $result['duration'] = round(microtime(true) - $t0, 2);
        return $result;
    }

    /**
     * An error text from the directory server, safe to store, log and print:
     * control characters (also terminal escape sequences, C1 codes) become
     * spaces, invalid UTF-8 is repaired, at most 300 characters. The server
     * may not be trustworthy (e.g. a preview against changed settings).
     */
    public static function cleanDetail(string $detail): string
    {
        $detail = preg_replace('/[\x00-\x1F\x7F]+/', ' ', $detail) ?? '';
        $detail = mb_convert_encoding($detail, 'UTF-8', 'UTF-8');
        $detail = preg_replace('/[\x{0080}-\x{009F}\x{2028}\x{2029}\x{202A}-\x{202E}\x{2066}-\x{2069}]+/u', ' ', $detail) ?? '';
        return mb_substr(trim($detail), 0, 300, 'UTF-8');
    }

    /**
     * Complete run as used by the CLI and the Settings page: checks, lock,
     * directory connection, run, status and security log.
     *
     * A dry run (preview) is never recorded and never written to the security
     * log - whatever its outcome, also a connection error.
     *
     * @param string $trigger "cron", "cli" or "web"
     * @param int|null $userId administrator who started it (web), null for the CLI
     * @param LdapClientInterface|null $client directory client; null = the real LDAP server (tests pass a stand-in)
     */
    public static function execute($db, string $trigger, array $opts = [], ?int $userId = null, ?LdapClientInterface $client = null): array
    {
        $result = self::emptyResult(time());
        $t0 = microtime(true);
        $ldapCfg = LdapConfig::load($db);
        $cfg = self::settings($db);

        // A run that cannot start is recorded too (except dry runs), so the
        // health check shows the problem of a cron job that never imports.
        // Dry runs write nothing, so they may look at settings not approved yet.
        $dryRun = !empty($opts['dry_run']);
        $stop = '';
        if (!self::ldapReady($ldapCfg)) {
            $stop = 'not_configured';
        } elseif (!$dryRun && !self::configApproved($db, $ldapCfg)) {
            $stop = 'config_changed';
        } elseif ($client === null && !function_exists('ldap_connect')) {
            $stop = 'no_extension';
        }
        if ($stop !== '') {
            $result = self::fail($result, $t0, $stop);
            if (!$dryRun) {
                self::record($db, $result, $trigger);
                logSecurityEventToDB($db, 'LDAP_SCHEDULE_FAILED', $userId, $trigger . ' ' . $stop);
            }
            return $result;
        }
        $lock = self::acquireLock();
        if ($lock === null) {
            return self::fail($result, $t0, 'locked');
        }
        try {
            try {
                $result = self::run($db, $client ?? new LdapService($ldapCfg), $ldapCfg, $cfg, $opts);
            } catch (Exception $e) {
                error_log('Scheduled LDAP import failed: ' . $e->getMessage());
                $result = self::fail($result, $t0, 'exception', $e->getMessage());
            }
            if (!$dryRun) {
                self::record($db, $result, $trigger);
            }
        } finally {
            self::releaseLock($lock);
        }

        if (!$dryRun) {
            $event = [
                self::STATUS_OK      => 'LDAP_SCHEDULE_RUN',
                self::STATUS_BLOCKED => 'LDAP_SCHEDULE_BLOCKED',
                self::STATUS_ERROR   => 'LDAP_SCHEDULE_FAILED',
            ][$result['status']] ?? 'LDAP_SCHEDULE_RUN';
            $details = $trigger . ' ' . json_encode($result['counts'])
                . ($result['code'] !== '' ? ' ' . $result['code'] : '')
                . (!empty($opts['ignore_brake']) ? ' (safety brake overridden)' : '');
            logSecurityEventToDB($db, $event, $userId, $details);
            logAddressRule($db, $userId, 'scheduled LDAP import', ['ids' => $result['rule_ids'] ?? []]);
        }
        unset($result['rule_ids']);
        return $result;
    }

    /** @return resource|null */
    public static function acquireLock()
    {
        $fh = @fopen(TMP_DIR . '/ldap-sync.lock', 'c');
        if ($fh === false) {
            return null;
        }
        if (!flock($fh, LOCK_EX | LOCK_NB)) {
            fclose($fh);
            return null;
        }
        return $fh;
    }

    public static function releaseLock($fh): void
    {
        if (is_resource($fh)) {
            flock($fh, LOCK_UN);
            fclose($fh);
        }
    }

    // -----------------------------------------------------------------
    // Texts
    // -----------------------------------------------------------------

    /** Interval label for the select box and the status line. */
    public static function intervalLabel(int $hours): string
    {
        switch ($hours) {
            case 1:   return t('Every hour');
            case 168: return t('Once a week');
            case 24:  return t('Once a day');
            default:  return t('Every {hours} hours', ['hours' => $hours]);
        }
    }

    /** One translated sentence about the outcome of a run. */
    public static function describe(array $run): string
    {
        $c = $run['counts'] + self::emptyResult(0)['counts'];
        switch ($run['code']) {
            case 'no_target':       return t('The selected user does not exist or is not active.');
            case 'empty_directory': return t('The directory returned no entries. Nothing was changed.');
            case 'no_extension':    return t('The PHP "ldap" extension is not installed on this server.');
            case 'not_configured':  return t('Please save the LDAP connection settings first (LDAP Import page).');
            case 'locked':          return t('Another LDAP import is running. Please try again in a moment.');
            case 'config_changed':  return t('The LDAP settings were changed after an administrator approved the scheduled import. Nothing was written. An administrator must check the LDAP settings and save the scheduled import again.');
            case 'exception':       return t('LDAP error: {message}', ['message' => $run['detail']]);
            case 'brake':
                return t('Safety brake: {changes} of {base} directory signatures would change (limit {limit} %). Nothing was written.', [
                    'changes' => (int)($run['brake']['changes'] ?? 0),
                    'base'    => (int)($run['brake']['base'] ?? 0),
                    'limit'   => (int)($run['brake']['limit'] ?? 0),
                ]);
        }
        $text = t('{entries} entries read: {created} new, {updated} updated, {unchanged} unchanged, {deactivated} deactivated, {reactivated} reactivated.', [
            'entries' => (int)$c['entries'], 'created' => (int)$c['created'], 'updated' => (int)$c['updated'],
            'unchanged' => (int)$c['unchanged'], 'deactivated' => (int)$c['deactivated'], 'reactivated' => (int)$c['reactivated'],
        ]);
        $extra = [];
        if ((int)$c['no_email'] > 0) {
            $extra[] = t('{count} without email address ignored', ['count' => (int)$c['no_email']]);
        }
        if ((int)$c['new_ignored'] > 0) {
            $extra[] = t('{count} new entries not imported (automatic import of new entries is off)', ['count' => (int)$c['new_ignored']]);
        }
        if ((int)$c['replaced'] > 0) {
            $extra[] = t('{count} older signatures with the same address deactivated', ['count' => (int)$c['replaced']]);
        }
        if ((int)$c['not_reactivated'] > 0) {
            $extra[] = t('{count} returning entries not reactivated because their address is used by another active signature', ['count' => (int)$c['not_reactivated']]);
        }
        if ((int)$c['skipped'] > 0) {
            $extra[] = t('{count} skipped (no matching active user, duplicate or no ID)', ['count' => (int)$c['skipped']]);
        }
        if ($run['code'] === 'truncated') {
            $extra[] = t('more than {max} entries: nothing was deactivated', ['max' => LdapImporter::MAX_ENTRIES]);
        }
        return $extra ? $text . ' ' . implode('; ', $extra) . '.' : $text;
    }

    /**
     * Row of the health check: [status, detail]. Off = ok. On: warn when the
     * last run failed or was blocked, or when no run happened for more than
     * twice the interval (cron job missing?).
     */
    public static function health($db, int $now): array
    {
        $cfg = self::settings($db);
        if (!$cfg['enabled']) {
            return ['ok', t('off')];
        }
        $last = self::lastRun($db);
        $since = $last['started'] > 0 ? $last['started'] : (int)getSetting($db, 'ldap_sched_enabled_at', (string)$now);
        $prefix = t('On') . ' (' . self::intervalLabel($cfg['interval']) . ')';
        if (!self::configApproved($db, LdapConfig::load($db))) {
            return ['warn', $prefix . ' - ' . t('paused: the LDAP settings were changed and must be approved by an administrator')];
        }
        if ($now - $since > 2 * $cfg['interval'] * 3600 + 3600) {
            return ['warn', $prefix . ' - ' . t('no run for a long time. Is the cron job for tools/ldap_sync.php set up?')];
        }
        if ($last['started'] <= 0) {
            return ['ok', $prefix . ' - ' . t('waiting for the first run')];
        }
        $when = date('Y-m-d H:i', $last['started']);
        if ($last['status'] === self::STATUS_OK) {
            return ['ok', $prefix . ' - ' . t('last run {time}: successful', ['time' => $when])];
        }
        return ['warn', $prefix . ' - ' . t('last run {time}: {text}', ['time' => $when, 'text' => self::describe($last)])];
    }
}
