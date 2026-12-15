<?php
/**
 * includes/LdapImporter.php
 *
 * Turns directory entries into SIGNATURES that are assigned to an existing
 * SubSignature user. No user accounts are created or changed.
 *
 * Two steps, so that nothing changes before an administrator has seen the result:
 *   1. fetchRows() reads the directory and validates every entry (read-only)
 *   2. evaluate()  compares the rows with the database for a chosen target user
 *      and template; applyPlan() then writes the selected rows in one transaction
 *
 * Rules:
 *   - Directory data is untrusted and validated like manual input.
 *   - Only signatures with source = 'ldap' are ever updated. Signatures that
 *     were created manually or by CSV import are never touched.
 *   - An imported signature is recognised again by its directory key (unique ID,
 *     or the DN if there is no unique ID), so repeated imports update instead of
 *     duplicating.
 *   - The target is either one chosen user, or "auto": every entry goes to the
 *     active user that has the same email address.
 */
class LdapImporter
{
    public const ACTION_CREATE    = 'create';
    public const ACTION_UPDATE    = 'update';
    public const ACTION_UNCHANGED = 'unchanged';
    public const ACTION_SKIP      = 'skip';

    public const TARGET_AUTO = 'auto';

    /** Machine-readable reasons of a skipped row (the 'skip_code' field). */
    public const SKIP_NO_ID      = 'no_id';
    public const SKIP_NO_EMAIL   = 'no_email';
    public const SKIP_DUPLICATE  = 'duplicate';
    public const SKIP_NO_USER    = 'no_user';

    /** Upper limit of directory entries shown / processed in one run. */
    public const MAX_ENTRIES = 5000;

    private $db;
    private $config;

    public function __construct($db, array $config)
    {
        $this->db = $db;
        $this->config = $config;
    }

    /**
     * Attributes requested from the directory.
     */
    public function requestedAttributes(): array
    {
        $c = $this->config;
        return array_values(array_filter(array_unique([
            $c['attr_username'], $c['attr_email'], $c['attr_name'], $c['attr_role'], $c['attr_phone'], $c['attr_id'],
            $c['attr_mobile'] ?? '', $c['attr_custom'] ?? '',
        ])));
    }

    /**
     * Reads and validates the directory entries.
     *
     * @return array ['rows' => [...], 'truncated' => bool]; every row has an 'idx'
     */
    public function fetchRows(LdapClientInterface $client): array
    {
        $entries = $client->search(
            $this->config['base_dn'],
            $this->config['user_filter'],
            $this->requestedAttributes(),
            self::MAX_ENTRIES
        );

        $rows = [];
        $seenKeys = [];
        $seenEmails = [];

        foreach ($entries as $entry) {
            $row = $this->mapEntry($entry);

            if ($row['action'] !== self::ACTION_SKIP) {
                $eKey = mb_strtolower($row['email'], 'UTF-8');
                if (isset($seenKeys[$row['key']])) {
                    $row = $this->skip($row, t('Duplicate entry in directory result'), self::SKIP_DUPLICATE);
                } elseif (isset($seenEmails[$eKey])) {
                    $row = $this->skip($row, t('Email address used by another directory entry'), self::SKIP_DUPLICATE);
                } else {
                    $seenKeys[$row['key']] = true;
                    $seenEmails[$eKey] = true;
                }
            }
            $row['idx'] = count($rows);
            $rows[] = $row;
        }

        return ['rows' => $rows, 'truncated' => count($entries) >= self::MAX_ENTRIES];
    }

    /**
     * Maps and validates one directory entry.
     */
    private function mapEntry(array $entry): array
    {
        $c = $this->config;
        $get = function (string $attr) use ($entry): string {
            if ($attr === '') return '';
            $vals = $entry['attributes'][strtolower($attr)] ?? [];
            return (string)($vals[0] ?? '');
        };

        $row = [
            'idx'      => 0,
            'action'   => 'pending',
            'reason'   => '',
            'skip_code' => '',
            'dn'       => cleanText($entry['dn'] ?? '', 512),
            'username' => cleanText($get($c['attr_username']), 64),
            'email'    => cleanText($get($c['attr_email']), 254),
            'name'     => cleanText($get($c['attr_name']), 100),
            'role'     => cleanText($get($c['attr_role']), 100),
            'phone'    => cleanText($get($c['attr_phone']), 30),
            // Optional fields: null when the attribute is not mapped - the value
            // already stored in SubSignature is then kept as it is.
            'mobile'   => ($c['attr_mobile'] ?? '') !== '' ? cleanText($get($c['attr_mobile']), 30) : null,
            'custom'   => ($c['attr_custom'] ?? '') !== '' ? cleanText($get($c['attr_custom']), SIGNATURE_CUSTOM_MAX) : null,
            'key'      => cleanText($get($c['attr_id']), 128),
            'user_id'  => 0,
            'user'     => '',
            'sig_id'   => 0,
        ];

        // Stable identity of the entry: the unique ID, otherwise the DN.
        if ($row['key'] === '') {
            $row['key'] = $row['dn'];
        }
        if ($row['key'] === '') {
            return $this->skip($row, t('Entry has neither a unique ID nor a DN'), self::SKIP_NO_ID);
        }
        if ($row['email'] === '' || !filter_var($row['email'], FILTER_VALIDATE_EMAIL)) {
            // Entries without a usable address (service accounts, rooms, ...) are ignored.
            return $this->skip($row, t('Missing or invalid email address'), self::SKIP_NO_EMAIL);
        }
        if ($row['name'] === '') {
            $row['name'] = $row['username'] !== '' ? $row['username'] : strstr($row['email'], '@', true);
        }
        // A phone number the signature validation would reject is dropped.
        if ($row['phone'] !== '' && !preg_match('/^[\+\d\s\-\(\)\/\.]{5,30}$/', $row['phone'])) {
            $row['phone'] = '';
        }
        if ($row['mobile'] !== null && $row['mobile'] !== '' && !isValidPhoneNumber($row['mobile'])) {
            $row['mobile'] = '';
        }
        return $row;
    }

    private function skip(array $row, string $reason, string $code = ''): array
    {
        $row['action'] = self::ACTION_SKIP;
        $row['reason'] = $reason;
        $row['skip_code'] = $code;
        return $row;
    }

    /**
     * Normalises a posted target: "auto" or the id of an active user, otherwise null.
     */
    public function normalizeTarget($raw): ?string
    {
        if ($raw === self::TARGET_AUTO) {
            return self::TARGET_AUTO;
        }
        if (is_string($raw) && preg_match('/^[1-9]\d{0,9}$/', $raw) && $this->activeUser((int)$raw) !== null) {
            return $raw;
        }
        return null;
    }

    /** @return array|null id, username, full_name of an active user */
    private function activeUser(int $id): ?array
    {
        $stmt = $this->db->prepare('SELECT id, username, full_name FROM users WHERE id = ? AND is_active = 1');
        $stmt->bindValue(1, $id, SQLITE3_INTEGER);
        return $stmt->execute()->fetchArray(SQLITE3_ASSOC) ?: null;
    }

    private static function userLabel(array $u): string
    {
        $name = trim((string)($u['full_name'] ?? ''));
        return $name !== '' && $name !== $u['username'] ? $name . ' (' . $u['username'] . ')' : (string)$u['username'];
    }

    /**
     * Decides create / update / unchanged / skip for every row, for the chosen
     * target and template.
     *
     * @param array  $rows          rows from fetchRows()
     * @param string $target        "auto" or a user id
     * @param string $template      template file name or "" for the system default
     * @param bool   $applyTemplate also change the template of signatures that already exist
     * @return array ['rows' => [...], 'counts' => [...]]
     */
    public function evaluate(array $rows, string $target, string $template, bool $applyTemplate): array
    {
        $effectiveTemplate = $template !== '' ? resolveTemplateName($template) : getDefaultTemplateName();

        // Resolve the target user(s).
        $fixedUser = null;
        $emailMap = [];
        if ($target === self::TARGET_AUTO) {
            $res = $this->db->query("SELECT id, username, full_name, email FROM users WHERE is_active = 1 AND email IS NOT NULL AND email != ''");
            while ($u = $res->fetchArray(SQLITE3_ASSOC)) {
                $emailMap[mb_strtolower($u['email'], 'UTF-8')] = $u;
            }
        } else {
            $fixedUser = $this->activeUser((int)$target);
        }

        $find = $this->db->prepare("SELECT id, name, role, email, phone, mobile, custom, template, ldap_key, COALESCE(is_active, 1) AS active FROM user_signatures
            WHERE user_id = ? AND source = 'ldap' AND (ldap_key = ? OR (ldap_key IS NULL AND LOWER(email) = LOWER(?)))
            ORDER BY (ldap_key = ?) DESC LIMIT 1");

        $counts = [self::ACTION_CREATE => 0, self::ACTION_UPDATE => 0, self::ACTION_UNCHANGED => 0, self::ACTION_SKIP => 0];
        $out = [];

        foreach ($rows as $row) {
            if ($row['action'] !== self::ACTION_SKIP) {
                $user = $fixedUser;
                if ($target === self::TARGET_AUTO) {
                    $user = $emailMap[mb_strtolower($row['email'], 'UTF-8')] ?? null;
                    if ($user === null) {
                        $row = $this->skip($row, t('No active user with this email address'), self::SKIP_NO_USER);
                    }
                } elseif ($user === null) {
                    $row = $this->skip($row, t('The selected user does not exist or is not active.'), self::SKIP_NO_USER);
                }

                if ($row['action'] !== self::ACTION_SKIP) {
                    $row['user_id'] = (int)$user['id'];
                    $row['user'] = self::userLabel($user);
                    $row['reason'] = '';
                    $row['skip_code'] = '';

                    $find->bindValue(1, $row['user_id'], SQLITE3_INTEGER);
                    $find->bindValue(2, $row['key'], SQLITE3_TEXT);
                    $find->bindValue(3, $row['email'], SQLITE3_TEXT);
                    $find->bindValue(4, $row['key'], SQLITE3_TEXT);
                    $existing = $find->execute()->fetchArray(SQLITE3_ASSOC) ?: null;

                    $row['dup'] = 0;
                    $row['note'] = '';
                    $row['key_only'] = false;
                    if (!$existing) {
                        $row['action'] = self::ACTION_CREATE;
                        $row['sig_id'] = 0;
                        $row['sig_active'] = true;
                        $row['email_changed'] = true;
                    } else {
                        $row['sig_id'] = (int)$existing['id'];
                        $row['sig_active'] = (int)$existing['active'] !== 0;
                        $row['email_changed'] = !sameAddress((string)$existing['email'], $row['email']);
                        $changedFields = (string)$existing['name'] !== $row['name']
                            || (string)$existing['role'] !== $row['role']
                            || (string)$existing['email'] !== $row['email']
                            || (string)$existing['phone'] !== $row['phone']
                            || (($row['mobile'] ?? null) !== null && (string)($existing['mobile'] ?? '') !== $row['mobile'])
                            || (($row['custom'] ?? null) !== null && (string)($existing['custom'] ?? '') !== $row['custom'])
                            || ($applyTemplate && (string)$existing['template'] !== $effectiveTemplate);
                        $keyChanged = (string)($existing['ldap_key'] ?? '') !== $row['key'];
                        $row['action'] = ($changedFields || $keyChanged) ? self::ACTION_UPDATE : self::ACTION_UNCHANGED;
                        // Only the directory ID is added to a signature imported before
                        // IDs existed: not a real change (the safety brake ignores it).
                        $row['key_only'] = !$changedFields && $keyChanged && (string)($existing['ldap_key'] ?? '') === '';
                    }
                    // Duplicate rule (2.1.1): an active signature that gets this address
                    // (new, or an active one with a new address) replaces the others.
                    if ($row['sig_active'] && $row['email_changed'] && $row['action'] !== self::ACTION_UNCHANGED) {
                        $row['dup'] = count(activeSignaturesWithAddress($this->db, $row['email'], $row['sig_id'] ? [$row['sig_id']] : []));
                        if ($row['dup'] > 0) {
                            $row['note'] = addressDuplicatePolicy($this->db) === ADDRESS_POLICY_DEACTIVATE
                                ? t('Address already used by active signatures: {count}. They will be deactivated.', ['count' => $row['dup']])
                                : t('Address already used by active signatures: {count}.', ['count' => $row['dup']]);
                        }
                    }
                }
            }
            $counts[$row['action']]++;
            $out[] = $row;
        }
        $counts['total'] = count($out);

        return ['rows' => $out, 'counts' => $counts];
    }

    /** Prepared statements of one import run, created on first use. */
    private $statements = [];

    private function statement(string $sql): SQLite3Stmt
    {
        if (!isset($this->statements[$sql])) {
            $this->statements[$sql] = $this->db->prepare($sql);
        }
        $st = $this->statements[$sql];
        $st->reset();
        $st->clear();
        return $st;
    }

    /** Puts the optional import tag on one signature (inside the import transaction). */
    private function tagRow(int $signatureId, int $tagId, array &$result): void
    {
        if ($tagId <= 0 || $signatureId <= 0) {
            return;
        }
        $st = $this->statement('INSERT OR IGNORE INTO signature_tag_map (signature_id, tag_id)
                                SELECT id, ? FROM user_signatures WHERE id = ?');
        $st->bindValue(1, $tagId, SQLITE3_INTEGER);
        $st->bindValue(2, $signatureId, SQLITE3_INTEGER);
        $st->execute();
        if ($this->db->changes() > 0) {
            $result['tagged']++;
        }
    }

    /**
     * Writes the selected rows. Everything happens in one transaction: all or nothing.
     * The rows are evaluated again inside the transaction, because the preview may be
     * a few minutes old.
     *
     * @param array $rows     rows from fetchRows()
     * @param int[] $selected row indices (idx) chosen by the administrator
     * @param int   $tagId    optional tag (signature_tags.id) put on every imported signature, 0 = none
     * @return array counts: created, updated, unchanged, skipped, tagged
     * @throws Exception
     */
    public function applyPlan(array $rows, string $target, string $template, bool $applyTemplate, array $selected, int $tagId = 0): array
    {
        $db = $this->db;
        $db->exec('BEGIN IMMEDIATE');
        try {
            $evaluated = $this->evaluate($rows, $target, $template, $applyTemplate);
            $result = $this->writeEvaluated($evaluated['rows'], $template, $applyTemplate, $selected, $tagId);
            $db->exec('COMMIT');
        } catch (Exception $e) {
            $db->exec('ROLLBACK');
            throw $e;
        }
        return $result;
    }

    /**
     * Writes the selected rows of an evaluate() result. Does NOT open a transaction:
     * the caller must hold one (applyPlan(), or the scheduled import, which also
     * deactivates signatures in the same transaction).
     *
     * @param array $evaluatedRows rows from evaluate() made inside the caller's transaction
     * @param int[] $selected      row indices (idx) to write
     * @return array counts: created, updated, unchanged, skipped, tagged, replaced (older signatures with
     *               the same address deactivated, 2.1.1) and 'rule' (applyAddressRule() total incl. IDs)
     */
    public function writeEvaluated(array $evaluatedRows, string $template, bool $applyTemplate, array $selected, int $tagId = 0): array
    {
        $db = $this->db;
        $effectiveTemplate = $template !== '' ? resolveTemplateName($template) : getDefaultTemplateName();
        $chosen = array_fill_keys(array_map('intval', $selected), true);
        $result = ['created' => 0, 'updated' => 0, 'unchanged' => 0, 'skipped' => 0, 'tagged' => 0, 'replaced' => 0,
                   'rule' => ['others' => 0, 'deactivated' => 0, 'ids' => []]];

        foreach ($evaluatedRows as $row) {
            if (!isset($chosen[$row['idx']])) {
                continue;
            }
            switch ($row['action']) {
                case self::ACTION_CREATE:
                    $in = $this->statement("INSERT INTO user_signatures (user_id, name, role, email, phone, template, source, ldap_key, mobile, custom, updated_at)
                                        VALUES (?, ?, ?, ?, ?, ?, 'ldap', ?, ?, ?, datetime('now'))");
                    $in->bindValue(1, $row['user_id'], SQLITE3_INTEGER);
                    $in->bindValue(2, $row['name'], SQLITE3_TEXT);
                    $in->bindValue(3, $row['role'], SQLITE3_TEXT);
                    $in->bindValue(4, $row['email'], SQLITE3_TEXT);
                    $in->bindValue(5, $row['phone'], SQLITE3_TEXT);
                    $in->bindValue(6, $effectiveTemplate, SQLITE3_TEXT);
                    $in->bindValue(7, $row['key'], SQLITE3_TEXT);
                    $in->bindValue(8, (string)($row['mobile'] ?? ''), SQLITE3_TEXT);
                    $in->bindValue(9, (string)($row['custom'] ?? ''), SQLITE3_TEXT);
                    $in->execute();
                    $newId = (int)$db->lastInsertRowID();
                    $result['created']++;
                    $result['rule'] = addressRuleAdd($result['rule'], applyAddressRule($db, $row['email'], $newId));
                    $this->tagRow($newId, $tagId, $result);
                    break;

                case self::ACTION_UPDATE:
                    $setMobile = ($row['mobile'] ?? null) !== null;
                    $setCustom = ($row['custom'] ?? null) !== null;
                    $sql = "UPDATE user_signatures SET name = ?, role = ?, email = ?, phone = ?, ldap_key = ?"
                         . ($setMobile ? ', mobile = ?' : '')
                         . ($setCustom ? ', custom = ?' : '')
                         . ($applyTemplate ? ', template = ?' : '')
                         . ", updated_at = datetime('now') WHERE id = ? AND user_id = ? AND source = 'ldap'";
                    $up = $this->statement($sql); // at most eight variants (mobile / custom / template)
                    $n = 1;
                    $up->bindValue($n++, $row['name'], SQLITE3_TEXT);
                    $up->bindValue($n++, $row['role'], SQLITE3_TEXT);
                    $up->bindValue($n++, $row['email'], SQLITE3_TEXT);
                    $up->bindValue($n++, $row['phone'], SQLITE3_TEXT);
                    $up->bindValue($n++, $row['key'], SQLITE3_TEXT);
                    if ($setMobile) {
                        $up->bindValue($n++, $row['mobile'], SQLITE3_TEXT);
                    }
                    if ($setCustom) {
                        $up->bindValue($n++, $row['custom'], SQLITE3_TEXT);
                    }
                    if ($applyTemplate) {
                        $up->bindValue($n++, $effectiveTemplate, SQLITE3_TEXT);
                    }
                    $up->bindValue($n++, $row['sig_id'], SQLITE3_INTEGER);
                    $up->bindValue($n++, $row['user_id'], SQLITE3_INTEGER);
                    $up->execute();
                    $result['updated']++;
                    if (!empty($row['sig_active']) && !empty($row['email_changed'])) {
                        $result['rule'] = addressRuleAdd($result['rule'], applyAddressRule($db, $row['email'], (int)$row['sig_id']));
                    }
                    $this->tagRow((int)$row['sig_id'], $tagId, $result);
                    break;

                case self::ACTION_UNCHANGED:
                    $result['unchanged']++;
                    $this->tagRow((int)$row['sig_id'], $tagId, $result);
                    break;

                default:
                    $result['skipped']++;
            }
        }
        $result['replaced'] = $result['rule']['deactivated'];
        return $result;
    }
}

/**
 * LdapPreviewStore - the directory rows of an LDAP preview, kept between the
 * preview and the import (files in the private tmp directory, mode 0600).
 *
 * A preview belongs to the administrator who created it and expires after
 * 30 minutes; files older than an hour are removed on the next page view.
 * Tokens are 32 random hex characters, so a token can never name another file.
 */
final class LdapPreviewStore
{
    public const LIFETIME = 1800;
    private const PURGE_AFTER = 3600;

    /** File of a token, or null for anything that is not a valid token. */
    public static function path(string $token): ?string
    {
        return preg_match('/^[a-f0-9]{32}$/', $token) ? TMP_DIR . '/ldap_plan_' . $token . '.json' : null;
    }

    /** Stores the rows and returns the new token. */
    public static function save(array $plan, int $adminId): string
    {
        $token = bin2hex(random_bytes(16));
        $path = (string)self::path($token);
        $json = json_encode(['admin_id' => $adminId, 'created' => time(), 'plan' => $plan],
            JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
        $old = umask(0077);
        try {
            file_put_contents($path, (string)$json, LOCK_EX);
        } finally {
            umask($old);
        }
        @chmod($path, 0600);
        return $token;
    }

    /** The stored rows, or null when the token is unknown, expired or belongs to someone else. */
    public static function load(string $token, int $adminId): ?array
    {
        $path = self::path($token);
        if ($path === null || !is_file($path)) {
            return null;
        }
        $data = json_decode((string)file_get_contents($path), true);
        if (!is_array($data) || (int)($data['admin_id'] ?? 0) !== $adminId || time() - (int)($data['created'] ?? 0) > self::LIFETIME
            || !isset($data['plan']['rows']) || !is_array($data['plan']['rows'])) {
            // Only the owner's own expired preview is removed here; a foreign one stays untouched.
            if (is_array($data) && (int)($data['admin_id'] ?? 0) === $adminId) {
                @unlink($path);
            }
            return null;
        }
        return $data['plan'];
    }

    public static function delete(string $token): void
    {
        $path = self::path($token);
        if ($path !== null && is_file($path)) {
            @unlink($path);
        }
    }

    /** Removes abandoned previews (or all of them, e.g. when the configuration is deleted). */
    public static function purge(bool $all = false): void
    {
        foreach (glob(TMP_DIR . '/ldap_plan_*.json') ?: [] as $file) {
            if (is_file($file) && ($all || time() - (int)filemtime($file) > self::PURGE_AFTER)) {
                @unlink($file);
            }
        }
    }
}
