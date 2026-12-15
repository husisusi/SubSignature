<?php
/**
 * all_signatures.php - list, filter and manage signatures.
 *
 * Users see and change their own signatures; administrators and technicians
 * ("staff") see all signatures and can narrow the list to one user.
 *
 * Request flow:
 *   1. scope and filters (every value validated, only ever bound as parameters)
 *   2. actions (POST + CSRF) - handled before any list query and answered with a redirect
 *   3. signature viewer (GET ?viewer=1, JSON) and infinite scroll (GET ?ajax=1, HTML rows)
 *   4. page
 *
 * The page contains no inline script: behaviour lives in js/all-signatures.js and
 * js/signature-viewer.js, settings come as JSON data blocks. The Content-Security-
 * Policy of this page therefore forbids inline scripts (CSP_STRICT_SCRIPTS).
 */
define('CSP_STRICT_SCRIPTS', true);
require_once 'includes/config.php';
require_once 'includes/signature_list.php';
requireLogin();

// ---------------------------------------------------------------------
// 1. SCOPE AND FILTERS
// ---------------------------------------------------------------------
$current_user_id = (int)$_SESSION['user_id'];
$is_admin = isStaff(); // administrators and technicians work with all signatures

// Users always see their own signatures. Staff see all users by default and can
// narrow the list to one user.
$target_user_id = $current_user_id;
if ($is_admin) {
    $target_user_id = 'all';
    $rawUid = is_string($_GET['user_id'] ?? null) ? $_GET['user_id'] : 'all';
    if (preg_match('/^[1-9]\d{0,9}$/', $rawUid)) {
        $target_user_id = (int)$rawUid;
    }
}
$scopeAll = ($target_user_id === 'all');

// Sort orders: the SQL comes from this whitelist only, never from user text.
$sortOptions = [
    'newest'   => ['label' => t('Newest first'), 'sql' => 's.created_at DESC, s.id DESC'],
    'oldest'   => ['label' => t('Oldest first'), 'sql' => 's.created_at ASC, s.id ASC'],
    'name'     => ['label' => t('Name (A-Z)'),   'sql' => 's.name COLLATE NOCASE ASC, s.id ASC'],
    'email'    => ['label' => t('Email (A-Z)'),  'sql' => 's.email COLLATE NOCASE ASC, s.id ASC'],
    'template' => ['label' => t('Template'),     'sql' => 's.template ASC, s.name COLLATE NOCASE ASC, s.id ASC'],
];
$rawSort   = (string)($_GET['sort'] ?? 'newest');
$rawTag    = (string)($_GET['tag'] ?? '');
$rawSrc    = (string)($_GET['source'] ?? '');
$rawStatus = (string)($_GET['status'] ?? '');
$f = [
    'user_id'  => $target_user_id,
    'search'   => cleanText($_GET['search'] ?? '', 100),
    'template' => cleanText($_GET['template'] ?? '', 120),
    'source'   => in_array($rawSrc, ['manual', 'csv', 'ldap'], true) ? $rawSrc : '',
    'tag'      => ($rawTag === 'none' || preg_match('/^[1-9]\d{0,9}$/', $rawTag)) ? $rawTag : '',
    // duplicate: active signatures whose address another active one uses (2.1.1);
    // foreign (staff): active signatures of users with an address that is not theirs.
    'status'   => in_array($rawStatus, $is_admin ? ['active', 'inactive', 'duplicate', 'foreign'] : ['active', 'inactive', 'duplicate'], true) ? $rawStatus : '',
    'sort'     => isset($sortOptions[$rawSort]) ? $rawSort : 'newest',
];
$filterQS = sigQuery($f);
$filtersActive = ($f['search'] !== '' || $f['template'] !== '' || $f['source'] !== '' || $f['tag'] !== '' || $f['status'] !== '');
$orderSQL = $sortOptions[$f['sort']]['sql'];

// WHERE clause of the list. The viewer, the infinite scroll and "Delete all"
// use exactly this clause, so they never reach more than the list shows.
$params = [];
$whereClauses = [];
if (!$scopeAll) {
    $whereClauses[] = 's.user_id = :uid';
    $params[':uid'] = $target_user_id;
}
if ($f['search'] !== '') {
    $whereClauses[] = "(s.name LIKE :search ESCAPE '\\' OR s.email LIKE :search ESCAPE '\\' OR s.role LIKE :search ESCAPE '\\')";
    $params[':search'] = '%' . addcslashes($f['search'], '%_\\') . '%';
}
if ($f['template'] !== '') {
    $whereClauses[] = 's.template = :tpl';
    $params[':tpl'] = $f['template'];
}
if ($f['source'] === 'manual') {
    $whereClauses[] = "(s.source IS NULL OR s.source = 'manual')";
} elseif ($f['source'] !== '') {
    $whereClauses[] = 's.source = :src';
    $params[':src'] = $f['source'];
}
if ($f['tag'] === 'none') {
    $whereClauses[] = 'NOT EXISTS (SELECT 1 FROM signature_tag_map m WHERE m.signature_id = s.id)';
} elseif ($f['tag'] !== '') {
    $whereClauses[] = 'EXISTS (SELECT 1 FROM signature_tag_map m WHERE m.signature_id = s.id AND m.tag_id = :tag)';
    $params[':tag'] = (int)$f['tag'];
}
if ($f['status'] === 'active') {
    $whereClauses[] = 'COALESCE(s.is_active, 1) <> 0';
} elseif ($f['status'] === 'inactive') {
    $whereClauses[] = 'COALESCE(s.is_active, 1) = 0';
} elseif ($f['status'] === 'duplicate') {
    // Users only see duplicates among their own signatures; staff across all accounts.
    $whereClauses[] = addressDuplicateSql(!$is_admin);
} elseif ($f['status'] === 'foreign') {
    $whereClauses[] = addressForeignSql();
}
$whereSQL = $whereClauses ? 'WHERE ' . implode(' AND ', $whereClauses) : '';

/** Number of signatures in the current list. */
$countList = static function () use ($db, $whereSQL, $params): int {
    $st = $db->prepare("SELECT COUNT(*) FROM user_signatures s $whereSQL");
    bindStatementParams($st, $params);
    return (int)$st->execute()->fetchArray(SQLITE3_NUM)[0];
};

$allTemplates = listSignatureTemplates();

// ---------------------------------------------------------------------
// 2. ACTIONS (POST + CSRF), answered with a redirect back to the same list
// ---------------------------------------------------------------------
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    requireCsrf();
    $action = (string)($_POST['action'] ?? '');
    $redirect = 'all_signatures.php?' . $filterQS;

    /** Stores the message and goes back to the list. */
    $finish = static function (string $type, string $text, ?string $to = null) use ($redirect): void {
        if ($text !== '') {
            setFlash($type, $text);
        }
        header('Location: ' . ($to ?? $redirect));
        exit;
    };

    /** Signature IDs of a bulk form: unique, positive, at most 1000. */
    $postedIds = static function (): array {
        $raw = $_POST['ids'] ?? [];
        $ids = is_array($raw) ? $raw : explode(',', (string)$raw);
        $ids = array_filter(array_map('intval', $ids), static function ($v) { return $v > 0; });
        return array_values(array_slice(array_unique($ids), 0, 1000));
    };

    /**
     * Runs one statement for every posted ID inside a transaction and returns the
     * number of changed rows. $sql must contain :id. For users (not staff) an extra
     * "AND user_id = :own" limits it to their own signatures, so statements that
     * users may run must end in a WHERE clause on user_signatures.
     */
    $forEachId = static function (string $sql, array $ids, array $bind = []) use ($db, $is_admin, $current_user_id): int {
        if (!$is_admin) {
            $sql .= ' AND user_id = :own';
        }
        $st = $db->prepare($sql);
        $count = 0;
        $db->exec('BEGIN');
        foreach ($ids as $id) {
            bindStatementParams($st, $bind);
            $st->bindValue(':id', $id, SQLITE3_INTEGER);
            if (!$is_admin) {
                $st->bindValue(':own', $current_user_id, SQLITE3_INTEGER);
            }
            $st->execute();
            $count += $db->changes();
            $st->reset();
        }
        $db->exec('COMMIT');
        return $count;
    };

    // Single-signature actions are limited to the list scope: users their own
    // signatures, staff the selected user (or everyone). The condition is part
    // of every UPDATE / DELETE itself, not only a check before it.
    $scopeSql = $scopeAll ? '' : ' AND user_id = :uid';
    $bindScope = static function (SQLite3Stmt $st) use ($scopeAll, $target_user_id): void {
        if (!$scopeAll) {
            $st->bindValue(':uid', $target_user_id, SQLITE3_INTEGER);
        }
    };

    switch ($action) {
        case 'delete_one':
            $st = $db->prepare('DELETE FROM user_signatures WHERE id = :id' . $scopeSql);
            $st->bindValue(':id', (int)($_POST['id'] ?? 0), SQLITE3_INTEGER);
            $bindScope($st);
            $st->execute();
            $finish('success', t('Signature deleted.'));
            break;

        case 'update_one':
            $id = (int)($_POST['id'] ?? 0);
            $st = $db->prepare('SELECT user_id, email, COALESCE(is_active, 1) AS active FROM user_signatures WHERE id = :id' . $scopeSql);
            $st->bindValue(':id', $id, SQLITE3_INTEGER);
            $bindScope($st);
            $owner = $st->execute()->fetchArray(SQLITE3_ASSOC);
            if (!$owner) {
                $finish('error', t('Signature not found.'));
            }
            [$fields, $errors] = validateSignatureFields($_POST, true);
            if (!$errors && ($addressError = signatureAddressError($db, $current_user_id, $is_admin, $fields['email'])) !== '') {
                $errors[] = $addressError;
            }
            if ($errors) {
                $finish('error', implode(' ', $errors));
            }

            $db->exec('BEGIN');
            // The scope is checked above and repeated on the UPDATE itself, so the
            // write is never broader than what was verified.
            $upd = $db->prepare("UPDATE user_signatures SET name = :name, role = :role, email = :email, phone = :phone,
                                 mobile = :mobile, custom = :custom, template = :tpl, updated_at = datetime('now')
                                 WHERE id = :id" . $scopeSql);
            foreach (['name', 'role', 'email', 'phone', 'mobile', 'custom'] as $field) {
                $upd->bindValue(':' . $field, $fields[$field], SQLITE3_TEXT);
            }
            $upd->bindValue(':tpl', resolveTemplateName((string)($_POST['template'] ?? '')), SQLITE3_TEXT);
            $upd->bindValue(':id', $id, SQLITE3_INTEGER);
            $bindScope($upd);
            $upd->execute();
            if ($db->changes() === 0) {
                // Deleted or moved between the check and the write: change nothing.
                $db->exec('ROLLBACK');
                $finish('error', t('Signature not found.'));
            }
            // A new address of an active signature: the duplicate rule (2.1.1).
            $rule = ['others' => 0, 'deactivated' => 0, 'ids' => []];
            if ((int)$owner['active'] !== 0 && !sameAddress((string)$owner['email'], $fields['email'])) {
                $rule = applyAddressRule($db, $fields['email'], $id);
            }

            // Tags: staff only (same boundary as create_tag / delete_tag / bulk_tag).
            if ($is_admin) {
                $rawTagIds = $_POST['tags'] ?? [];
                $tagIds = is_array($rawTagIds)
                    ? array_values(array_unique(array_filter(array_map('intval', $rawTagIds), static function ($v) { return $v > 0; })))
                    : [];
                $del = $db->prepare('DELETE FROM signature_tag_map WHERE signature_id = :id');
                $del->bindValue(':id', $id, SQLITE3_INTEGER);
                $del->execute();
                // INSERT ... SELECT: only tags that really exist are linked.
                $ins = $db->prepare('INSERT OR IGNORE INTO signature_tag_map (signature_id, tag_id) SELECT :id, id FROM signature_tags WHERE id = :tag');
                foreach ($tagIds as $tagId) {
                    $ins->bindValue(':id', $id, SQLITE3_INTEGER);
                    $ins->bindValue(':tag', $tagId, SQLITE3_INTEGER);
                    $ins->execute();
                    $ins->reset();
                }
            }
            $db->exec('COMMIT');

            if ($is_admin) {
                logSecurityEventToDB($db, 'SIGNATURE_EDITED', $current_user_id, 'id ' . $id . ' (user ' . (int)$owner['user_id'] . ')');
            }
            logAddressRule($db, $current_user_id, 'edit of signature ' . $id, $rule);
            $finish('success', trim(t('Signature updated.') . ' ' . addressRuleMessage($rule)));
            break;

        case 'set_active':
            // An inactive signature stays in SubSignature, but the API no longer
            // hands it to the agents and Gmail no longer receives it. updated_at
            // changes, so clients asking for "updated_since" see a reactivated one.
            // A decision by hand clears ldap_auto_off: the scheduled LDAP import
            // then never switches this signature back on by itself.
            // Switching on follows the email address rules (2.1.1): users only
            // signatures with their own address, and the duplicate rule.
            $id = (int)($_POST['id'] ?? 0);
            $newActive = ((string)($_POST['active'] ?? '') === '1') ? 1 : 0;
            $sig = $db->prepare('SELECT email FROM user_signatures WHERE id = :id' . $scopeSql);
            $sig->bindValue(':id', $id, SQLITE3_INTEGER);
            $bindScope($sig);
            $sigRow = $sig->execute()->fetchArray(SQLITE3_ASSOC);
            if (!$sigRow) {
                $finish('error', t('Signature not found.'));
            }
            if ($newActive && ($addressError = signatureAddressError($db, $current_user_id, $is_admin, (string)$sigRow['email'])) !== '') {
                $finish('error', $addressError);
            }
            $rule = ['others' => 0, 'deactivated' => 0, 'ids' => []];
            $db->exec('BEGIN IMMEDIATE');
            $st = $db->prepare("UPDATE user_signatures SET is_active = :a, ldap_auto_off = 0, updated_at = datetime('now')
                                WHERE id = :id AND COALESCE(is_active, 1) <> :a" . $scopeSql);
            $st->bindValue(':a', $newActive, SQLITE3_INTEGER);
            $st->bindValue(':id', $id, SQLITE3_INTEGER);
            $bindScope($st);
            $st->execute();
            $changed = $db->changes() > 0;
            if ($changed && $newActive) {
                $rule = applyAddressRule($db, (string)$sigRow['email'], $id);
            }
            $db->exec('COMMIT');
            if ($changed) {
                logSecurityEventToDB($db, $newActive ? 'SIGNATURE_ACTIVATED' : 'SIGNATURE_DEACTIVATED', $current_user_id, 'id ' . $id);
                logAddressRule($db, $current_user_id, 'activation of signature ' . $id, $rule);
                $finish('success', trim(($newActive ? t('Signature activated.') : t('Signature deactivated.')) . ' ' . addressRuleMessage($rule)));
            }
            $finish('success', '');
            break;

        case 'bulk_active':
            $ids = $postedIds();
            if (!$ids) {
                $finish('error', t('No signatures selected.'));
            }
            $newActive = ((string)($_POST['active'] ?? '') === '1') ? 1 : 0;
            if (!$newActive) {
                $count = $forEachId("UPDATE user_signatures SET is_active = 0, ldap_auto_off = 0, updated_at = datetime('now')
                                     WHERE id = :id AND COALESCE(is_active, 1) <> 0", $ids);
                logSecurityEventToDB($db, 'SIGNATURES_DEACTIVATED', $current_user_id, $count . ' signatures');
                $finish('success', t('{count} signatures deactivated.', ['count' => $count]));
            }
            // Switching on (2.1.1): in ID order, so of several selected signatures
            // with one address the newest stays active (duplicate rule). Users skip
            // signatures with an address that is not their own.
            sort($ids);
            $sel = $db->prepare('SELECT email FROM user_signatures WHERE id = :id AND COALESCE(is_active, 1) = 0'
                                . ($is_admin ? '' : ' AND user_id = :own'));
            $on = $db->prepare("UPDATE user_signatures SET is_active = 1, ldap_auto_off = 0, updated_at = datetime('now')
                                WHERE id = :id AND COALESCE(is_active, 1) = 0" . ($is_admin ? '' : ' AND user_id = :own'));
            $count = 0;
            $refused = 0;
            $rule = ['others' => 0, 'deactivated' => 0, 'ids' => []];
            $db->exec('BEGIN IMMEDIATE');
            foreach ($ids as $id) {
                $sel->bindValue(':id', $id, SQLITE3_INTEGER);
                if (!$is_admin) {
                    $sel->bindValue(':own', $current_user_id, SQLITE3_INTEGER);
                }
                $row = $sel->execute()->fetchArray(SQLITE3_ASSOC);
                $sel->reset();
                if (!$row) {
                    continue;
                }
                if (signatureAddressError($db, $current_user_id, $is_admin, (string)$row['email']) !== '') {
                    $refused++;
                    continue;
                }
                $on->bindValue(':id', $id, SQLITE3_INTEGER);
                if (!$is_admin) {
                    $on->bindValue(':own', $current_user_id, SQLITE3_INTEGER);
                }
                $on->execute();
                $on->reset();
                if ($db->changes() > 0) {
                    $count++;
                    $rule = addressRuleAdd($rule, applyAddressRule($db, (string)$row['email'], $id));
                }
            }
            $db->exec('COMMIT');
            logSecurityEventToDB($db, 'SIGNATURES_ACTIVATED', $current_user_id, $count . ' signatures');
            logAddressRule($db, $current_user_id, 'bulk activation', $rule);
            $text = t('{count} signatures activated.', ['count' => $count]);
            if ($refused > 0) {
                $text .= ' ' . t('Not activated because the address is not your own: {count}.', ['count' => $refused]);
            }
            $finish($refused > 0 ? 'error' : 'success', trim($text . ' ' . addressRuleMessage($rule)));
            break;

        case 'delete_all':
            // Deletes exactly what the list shows. The form sends the number of
            // signatures the user confirmed; if the list changed meanwhile (or the
            // request reaches another scope than the one on screen), nothing happens.
            $expected = (string)($_POST['expected_total'] ?? '');
            if (!preg_match('/^\d{1,10}$/', $expected) || (int)$expected !== $countList()) {
                $finish('error', t('The list has changed. Nothing was deleted - please check the list and try again.'));
            }
            $del = $db->prepare("DELETE FROM user_signatures WHERE id IN (SELECT s.id FROM user_signatures s $whereSQL)");
            bindStatementParams($del, $params);
            $del->execute();
            $deleted = $db->changes();
            if ($is_admin) {
                logSecurityEventToDB($db, 'SIGNATURES_DELETED_ALL', $current_user_id,
                    'Scope: ' . ($scopeAll ? 'all users' : 'user ' . $target_user_id) . ($filtersActive ? ' (filtered)' : '') . ', ' . $deleted . ' signatures');
            }
            $finish('success', t('All signatures deleted!'));
            break;

        case 'delete_selected':
            $count = $forEachId('DELETE FROM user_signatures WHERE id = :id', $postedIds());
            if ($is_admin) {
                logSecurityEventToDB($db, 'SIGNATURES_DELETED_SELECTED', $current_user_id, $count . ' signatures');
            }
            $finish('success', t('{count} signatures deleted.', ['count' => $count]));
            break;

        case 'bulk_template':
            $tpl = (string)($_POST['template'] ?? '');
            $ids = $postedIds();
            if (!in_array($tpl, $allTemplates, true)) {
                $finish('error', t('Please choose a valid template.'));
            }
            if (!$ids) {
                $finish('error', t('No signatures selected.'));
            }
            $count = $forEachId("UPDATE user_signatures SET template = :t, updated_at = datetime('now') WHERE id = :id", $ids, [':t' => $tpl]);
            if ($is_admin) {
                logSecurityEventToDB($db, 'SIGNATURES_TEMPLATE_CHANGED', $current_user_id, $tpl . ': ' . $count . ' signatures');
            }
            $finish('success', t('Template changed for {count} signatures.', ['count' => $count]));
            break;
    }

    // ---- Tags: administrators and technicians only ---------------------
    if (in_array($action, ['create_tag', 'delete_tag', 'bulk_tag'], true) && !$is_admin) {
        http_response_code(403);
        exit(t('Access denied.'));
    }

    switch ($action) {
        case 'create_tag':
            $name = normalizeTagName($_POST['name'] ?? '');
            $color = normalizeTagColor($_POST['color'] ?? '');
            if ($name === '') {
                $finish('error', t('Invalid tag name. Use 1-32 letters, numbers, spaces or . _ - / &'));
            }
            if ((int)$db->querySingle('SELECT COUNT(*) FROM signature_tags') >= MAX_SIGNATURE_TAGS) {
                $finish('error', t('Too many tags.'));
            }
            $st = $db->prepare('INSERT OR IGNORE INTO signature_tags (name, color) VALUES (:n, :c)');
            $st->bindValue(':n', $name, SQLITE3_TEXT);
            $st->bindValue(':c', $color, SQLITE3_TEXT);
            $st->execute();
            if ($db->changes() === 0) {
                $finish('error', t('A tag with this name already exists.'));
            }
            logSecurityEventToDB($db, 'SIGNATURE_TAG_CREATED', $current_user_id, $name);
            $finish('success', t('Tag created.'));
            break;

        case 'delete_tag':
            $tagId = (int)($_POST['tag_id'] ?? 0);
            $st = $db->prepare('DELETE FROM signature_tags WHERE id = :id');
            $st->bindValue(':id', $tagId, SQLITE3_INTEGER);
            $st->execute();
            $deleted = $db->changes() > 0;
            if ($deleted) {
                logSecurityEventToDB($db, 'SIGNATURE_TAG_DELETED', $current_user_id, 'id ' . $tagId);
            }
            // A filter on the deleted tag would show an empty list.
            $to = ($f['tag'] === (string)$tagId) ? 'all_signatures.php?' . sigQuery($f, ['tag' => '']) : null;
            $finish('success', $deleted ? t('Tag deleted.') : '', $to);
            break;

        case 'bulk_tag':
            $tagId = (int)($_POST['tag_id'] ?? 0);
            $remove = ($_POST['mode'] ?? '') === 'remove';
            $ids = $postedIds();
            $st = $db->prepare('SELECT 1 FROM signature_tags WHERE id = :id');
            $st->bindValue(':id', $tagId, SQLITE3_INTEGER);
            if ($tagId <= 0 || !$st->execute()->fetchArray(SQLITE3_NUM)) {
                $finish('error', t('Please choose a tag.'));
            }
            if (!$ids) {
                $finish('error', t('No signatures selected.'));
            }
            // Staff only (checked above), so every signature may be tagged.
            // INSERT ... SELECT: only signatures that really exist are linked.
            $count = $forEachId($remove
                ? 'DELETE FROM signature_tag_map WHERE signature_id = :id AND tag_id = :tag'
                : 'INSERT OR IGNORE INTO signature_tag_map (signature_id, tag_id) SELECT id, :tag FROM user_signatures WHERE id = :id',
                $ids, [':tag' => $tagId]);
            $finish('success', $remove
                ? t('Tag removed from {count} signatures.', ['count' => $count])
                : t('Tag added to {count} signatures.', ['count' => $count]));
            break;
    }

    // Unknown action: back to the list.
    $finish('success', '');
}

$statusFreshnessHours = (int)getSetting($db, 'status_freshness_hours', '6');

// ---------------------------------------------------------------------
// 3a. SIGNATURE VIEWER ("Show all signatures" and the preview button of a row)
// ---------------------------------------------------------------------
// Returns ONE signature of the current list as JSON, using the WHERE clause and
// sort order above - exactly the scope of the list itself. Read-only GET; a
// signature is addressed by its position in the list (pos) or by its ID (id);
// the answer always carries both.
if (isset($_GET['viewer'])) {
    $vTotal = $countList();
    $rawVid = (string)($_GET['id'] ?? '');
    if ($rawVid !== '') {
        if (!preg_match('/^[1-9]\d{0,9}$/', $rawVid)) {
            viewerJson(['error' => 'bad_request'], 400);
        }
        $vid = (int)$rawVid;
        $vPos = -1;
        if (SQLite3::version()['versionNumber'] >= 3025000) {
            // Position in the filtered, sorted list (window function, SQLite 3.25+).
            $st = $db->prepare("SELECT rn FROM (SELECT s.id AS sid, ROW_NUMBER() OVER (ORDER BY $orderSQL) - 1 AS rn
                                FROM user_signatures s $whereSQL) WHERE sid = :vid");
            bindStatementParams($st, $params);
            $st->bindValue(':vid', $vid, SQLITE3_INTEGER);
            $r = $st->execute()->fetchArray(SQLITE3_ASSOC);
            if ($r) {
                $vPos = (int)$r['rn'];
            }
        } else {
            // Older SQLite: walk the IDs in list order (IDs only, cheap).
            $st = $db->prepare("SELECT s.id FROM user_signatures s $whereSQL ORDER BY $orderSQL");
            bindStatementParams($st, $params);
            $res = $st->execute();
            for ($i = 0; $r = $res->fetchArray(SQLITE3_NUM); $i++) {
                if ((int)$r[0] === $vid) {
                    $vPos = $i;
                    break;
                }
            }
        }
        // Not in this list: deleted meanwhile, or outside the caller's scope -
        // both answer the same, so the answer reveals nothing about other users.
        if ($vPos < 0) {
            viewerJson(['error' => 'not_found', 'total' => $vTotal], 404);
        }
    } else {
        $vPos = (int)($_GET['pos'] ?? 0);
        if ($vPos < 0 || $vPos >= $vTotal) {
            viewerJson(['error' => 'not_found', 'total' => $vTotal], 404);
        }
    }

    $st = $db->prepare("SELECT s.*, u.username FROM user_signatures s LEFT JOIN users u ON s.user_id = u.id
                        $whereSQL ORDER BY $orderSQL LIMIT 1 OFFSET :voff");
    bindStatementParams($st, $params);
    $st->bindValue(':voff', $vPos, SQLITE3_INTEGER);
    $vSig = $st->execute()->fetchArray(SQLITE3_ASSOC);
    if (!$vSig) {
        viewerJson(['error' => 'not_found', 'total' => $vTotal], 404);
    }

    $vHtml = renderStoredSignature($vSig);
    $vDevices = loadSignatureDeviceStatus($db, [$vSig])[(int)$vSig['id']] ?? [];
    $vSync = signatureSyncSummary($vSig, $vHtml, $vDevices, $statusFreshnessHours);
    $vTags = [];
    foreach (loadSignatureTags($db, [$vSig])[(int)$vSig['id']] ?? [] as $tg) {
        $vTags[] = ['name' => (string)$tg['name'], 'color' => normalizeTagColor($tg['color'])];
    }

    // Plain values only; the browser inserts them with textContent. The HTML is
    // the same sanitised rendering as download/API and is shown in a sandboxed
    // frame after a second, client-side sanitising pass.
    viewerJson([
        'total'    => $vTotal,
        'pos'      => $vPos,
        'id'       => (int)$vSig['id'],
        'name'     => (string)$vSig['name'],
        'role'     => (string)$vSig['role'],
        'email'    => (string)$vSig['email'],
        'active'   => (int)($vSig['is_active'] ?? 1) !== 0,
        'owner'    => $scopeAll ? (string)($vSig['username'] ?? '') : '',
        'template' => templateDisplayName((string)$vSig['template']),
        'source'   => sourceLabel(signatureSource($vSig)),
        'created'  => date('M d, Y', strtotime((string)$vSig['created_at']) ?: time()),
        'tags'     => $vTags,
        'sync'     => syncDetailsData((string)$vSig['name'], $vSync),
        'html'     => $vHtml,
    ]);
}

// ---------------------------------------------------------------------
// 3b. LIST (first page, or the next page for the infinite scroll)
// ---------------------------------------------------------------------
$page = max(1, min(100000, (int)($_GET['page'] ?? 1)));
$limit = 10;

$totalSignatures = $countList();
$st = $db->prepare("SELECT s.*, u.username FROM user_signatures s LEFT JOIN users u ON s.user_id = u.id
                    $whereSQL ORDER BY $orderSQL LIMIT :limit OFFSET :offset");
bindStatementParams($st, $params);
$st->bindValue(':limit', $limit, SQLITE3_INTEGER);
$st->bindValue(':offset', ($page - 1) * $limit, SQLITE3_INTEGER);
$res = $st->execute();
$signatures = [];
while ($row = $res->fetchArray(SQLITE3_ASSOC)) {
    $signatures[] = $row;
}
$sigTags = loadSignatureTags($db, $signatures);
$sigDeviceStatus = loadSignatureDeviceStatus($db, $signatures);

$renderRows = static function () use ($signatures, $f, $sigTags, $scopeAll, $sigDeviceStatus, $statusFreshnessHours): void {
    foreach ($signatures as $sig) {
        $id = (int)$sig['id'];
        renderSignatureRow($sig, $f, $sigTags[$id] ?? [], $scopeAll, $sigDeviceStatus[$id] ?? [], $statusFreshnessHours);
    }
};

// Infinite scroll: only the rows of the requested page (empty answer = end of list).
if (isset($_GET['ajax'])) {
    $renderRows();
    exit;
}

// ---------------------------------------------------------------------
// 3c. FILTER CHOICES (scope = selected user, ignoring the other filters)
// ---------------------------------------------------------------------
$users_list = [];
if ($is_admin) {
    $res = $db->query('SELECT id, username FROM users ORDER BY username ASC');
    while ($u = $res->fetchArray(SQLITE3_ASSOC)) {
        $users_list[] = $u;
    }
}

$scopeWhere = $scopeAll ? '' : 'WHERE s.user_id = :uid';
$bindUser = static function (SQLite3Stmt $st) use ($scopeAll, $target_user_id): SQLite3Stmt {
    if (!$scopeAll) {
        $st->bindValue(':uid', $target_user_id, SQLITE3_INTEGER);
    }
    return $st;
};

$facetTemplates = [];
$res = $bindUser($db->prepare("SELECT s.template AS template, COUNT(*) AS c FROM user_signatures s $scopeWhere
                              GROUP BY s.template ORDER BY s.template"))->execute();
while ($r = $res->fetchArray(SQLITE3_ASSOC)) {
    $facetTemplates[] = $r;
}

$facetTags = [];
$res = $bindUser($db->prepare('SELECT t.id, t.name, t.color, COUNT(s.id) AS c FROM signature_tags t
                    LEFT JOIN signature_tag_map m ON m.tag_id = t.id
                    LEFT JOIN user_signatures s ON s.id = m.signature_id ' . ($scopeAll ? '' : 'AND s.user_id = :uid') . '
                    GROUP BY t.id ' . ($is_admin ? '' : 'HAVING c > 0 ') . 'ORDER BY t.name COLLATE NOCASE'))->execute();
while ($r = $res->fetchArray(SQLITE3_ASSOC)) {
    $facetTags[] = $r;
}

$r = $bindUser($db->prepare("SELECT SUM(CASE WHEN COALESCE(s.is_active, 1) <> 0 THEN 1 ELSE 0 END) AS a,
                                    SUM(CASE WHEN COALESCE(s.is_active, 1) = 0 THEN 1 ELSE 0 END) AS i
                             FROM user_signatures s $scopeWhere"))->execute()->fetchArray(SQLITE3_ASSOC);
$facetStatus = ['active' => (int)($r['a'] ?? 0), 'inactive' => (int)($r['i'] ?? 0)];
$facetStatus['duplicate'] = (int)$bindUser($db->prepare('SELECT COUNT(*) FROM user_signatures s WHERE ' . addressDuplicateSql(!$is_admin)
    . ($scopeAll ? '' : ' AND s.user_id = :uid')))->execute()->fetchArray(SQLITE3_NUM)[0];
$facetStatus['foreign'] = $is_admin ? (int)$bindUser($db->prepare('SELECT COUNT(*) FROM user_signatures s WHERE ' . addressForeignSql()
    . ($scopeAll ? '' : ' AND s.user_id = :uid')))->execute()->fetchArray(SQLITE3_NUM)[0] : 0;

$templateKnown = $f['template'] === '' || in_array($f['template'], array_column($facetTemplates, 'template'), true);

$message = popFlash('success');
$errorMessage = popFlash('error');

// Settings of the page scripts (JSON data blocks are never executed; the HEX
// flags keep "</script" or quotes in a translation from ending the block).
// Endpoints are relative to the page's own address ("?..."), so they work with
// and without the pretty URLs of .htaccess.
$pageConfig = [
    'listQuery'  => $filterQS,
    'total'      => $totalSignatures,
    'deleteAll'  => ($scopeAll && !$filtersActive)
        ? t('Delete ALL signatures of ALL users? This cannot be undone.')
        : t('Delete ALL signatures displayed in this list?'),
    'i18n' => [
        'sendSelected'    => t('Send Selected'),
        'sendSelectedN'   => t('Send Selected ({count})'),
        'deleteSelected'  => t('Delete Selected'),
        'deleteSelectedN' => t('Delete Selected ({count})'),
        'selectedN'       => t('{count} selected'),
        'deleteN'         => t('Delete {count} signatures?'),
        'sendConfirm'     => t('Start sending emails to {count} users?'),
        'progress'        => t('{current} of {total}'),
        'connecting'      => t('Connecting to server...'),
        'stopNow'         => t('STOP IMMEDIATELY'),
        'stopped'         => t('STOPPED'),
        'done'            => t('DONE: {summary}'),
        'error'           => t('ERROR: {message}'),
        'aborted'         => t('ABORTED BY USER! Stopping immediately...'),
        'closed'          => t('Connection closed. Server will stop processing.'),
        'systemError'     => t('System Error: {message}'),
        'networkError'    => t('Network error'),
        'doneClose'       => t('Done (Close)'),
    ],
];
$viewerConfig = [
    'endpoint' => '?viewer=1&' . $filterQS,
    'total'    => $totalSignatures,
    'i18n'     => [
        'counter'    => t('{current} of {total}'),
        'failed'     => t('The signature could not be loaded.'),
        'gone'       => t('This signature is no longer in the list.'),
        'session'    => t('Your session has expired. Please sign in again.'),
        'empty'      => t('No signatures found.'),
        'copied'     => t('Signature copied - paste it into the signature settings of your mail program.'),
        'copyFailed' => t('The signature could not be copied. Please use the HTML code instead.'),
    ],
];
$optional = ' <span class="optional-hint">(' . et('optional') . ')</span>';
?>
<!DOCTYPE html>
<html lang="<?= e(currentLang()) ?>" dir="<?= e(langDir()) ?>">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title><?= et('All Signatures') ?> - SubSignature</title>
<?= i18nHead() ?>
<script src="<?= e(assetUrl('js/theme.js')) ?>"></script>
<link rel="stylesheet" href="<?= e(assetUrl('css/theme.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/style.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/all.min.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/signatures.css')) ?>">
<?= csrfMeta() ?>
</head>
<body>

<?php include __DIR__ . '/includes/sidebar.php'; ?>

<main class="main-content">
    <header class="page-header">
        <h2><?= et('Signature Management') ?></h2>
        <p><?= et('View, search and manage existing signatures.') ?></p>
    </header>

    <?= flashAlerts($message, $errorMessage) ?>

    <section class="card">
        <div class="card-header">
            <div class="card-title">
                <h3><i class="fas fa-list" aria-hidden="true"></i> <?= et('Signatures') ?></h3>
                <span class="count-badge"><?= (int)$totalSignatures ?></span>
            </div>

            <div class="header-actions">
                <?php if ($signatures): ?>
                <button type="button" id="btnShowAll" class="btn btn-sm btn-secondary btn-header"
                        title="<?= et('Browse the signatures of this list one by one, in the current filter and sort order.') ?>">
                    <i class="fas fa-images" aria-hidden="true"></i> <?= et('Show all signatures') ?>
                </button>
                <span class="toolbar-divider" aria-hidden="true"></span>
                <?php if ($is_admin): ?>
                <button type="button" id="btnSendSelected" class="btn btn-sm btn-primary btn-header btn-disabled" data-action="send-selected">
                    <i class="fas fa-paper-plane" aria-hidden="true"></i> <span class="btn-label"><?= et('Send Selected') ?></span>
                </button>
                <?php endif; ?>
                <button type="button" id="btnDeleteSelected" class="btn btn-sm btn-danger btn-header btn-disabled" data-action="delete-selected">
                    <i class="fas fa-trash" aria-hidden="true"></i> <span class="btn-label"><?= et('Delete Selected') ?></span>
                </button>
                <span class="toolbar-divider" aria-hidden="true"></span>
                <button type="button" class="btn btn-sm btn-danger btn-header" data-action="delete-all">
                    <i class="fas fa-trash-alt" aria-hidden="true"></i> <?= et('Delete All') ?>
                </button>
                <?php endif; ?>
            </div>
        </div>

        <?php if ($is_admin): ?>
        <details class="tag-manager">
            <summary><i class="fas fa-tags" aria-hidden="true"></i> <?= et('Manage tags') ?></summary>
            <div class="tag-manager-body">
                <?php foreach ($facetTags as $tg): ?>
                <span class="tag-item">
                    <span class="sig-tag tag-c-<?= e(normalizeTagColor($tg['color'])) ?>"><?= e($tg['name']) ?></span>
                    <button type="button" class="tag-del" data-post="all_signatures.php?<?= e($filterQS) ?>"
                            data-params="<?= e(json_encode(['action' => 'delete_tag', 'tag_id' => (string)(int)$tg['id']])) ?>"
                            data-confirm="<?= et('Delete this tag? It is removed from all signatures, the signatures themselves are kept.') ?>"
                            title="<?= et('Delete') ?>" aria-label="<?= et('Delete') ?>: <?= e($tg['name']) ?>"><i class="fas fa-times" aria-hidden="true"></i></button>
                </span>
                <?php endforeach; ?>
                <?php if (!$facetTags): ?><span class="muted-note"><?= et('No tags yet.') ?></span><?php endif; ?>
                <form method="POST" action="all_signatures.php?<?= e($filterQS) ?>" class="tag-create">
                    <?= csrfField() ?>
                    <input type="hidden" name="action" value="create_tag">
                    <input type="text" name="name" maxlength="32" required placeholder="<?= et('New tag') ?>" autocomplete="off" aria-label="<?= et('New tag') ?>">
                    <select name="color" aria-label="<?= et('Colour') ?>">
                        <?php foreach (signatureTagColors() as $c): ?>
                        <option value="<?= e($c) ?>"><?= e(signatureTagColorLabel($c)) ?></option>
                        <?php endforeach; ?>
                    </select>
                    <button type="submit" class="btn btn-sm btn-primary"><i class="fas fa-plus" aria-hidden="true"></i> <?= et('Create tag') ?></button>
                </form>
            </div>
        </details>
        <?php endif; ?>

        <div class="filter-bar">
            <form method="GET" action="all_signatures.php" class="filter-form">
                <div class="filter-row">
                    <input type="text" name="search" class="search-input" placeholder="<?= et('Search...') ?>" value="<?= e($f['search']) ?>" aria-label="<?= et('Search...') ?>">
                    <button type="submit" class="btn btn-primary"><?= et('Search') ?></button>
                    <?php if ($filtersActive || $f['sort'] !== 'newest'): ?>
                    <a href="all_signatures.php?user_id=<?= e(rawurlencode((string)$target_user_id)) ?>" class="btn btn-secondary"><?= et('Reset filters') ?></a>
                    <?php endif; ?>
                </div>
                <div class="filter-grid">
                    <?php if ($is_admin): ?>
                    <select name="user_id" class="user-select" aria-label="<?= et('User') ?>" data-autosubmit>
                        <option value="all" <?= $scopeAll ? 'selected' : '' ?>><?= et('All Users') ?></option>
                        <?php foreach ($users_list as $u): ?>
                        <option value="<?= (int)$u['id'] ?>" <?= ((int)$u['id'] === $target_user_id) ? 'selected' : '' ?>><?= e($u['username']) ?><?= (int)$u['id'] === $current_user_id ? ' (' . et('me') . ')' : '' ?></option>
                        <?php endforeach; ?>
                    </select>
                    <?php else: ?>
                    <input type="hidden" name="user_id" value="<?= (int)$target_user_id ?>">
                    <?php endif; ?>

                    <select name="template" class="user-select" aria-label="<?= et('Template') ?>" data-autosubmit>
                        <option value=""><?= et('All templates') ?></option>
                        <?php foreach ($facetTemplates as $ft): ?>
                        <option value="<?= e($ft['template']) ?>" <?= ((string)$ft['template'] === $f['template']) ? 'selected' : '' ?>><?= e(templateDisplayName((string)$ft['template'])) ?> (<?= (int)$ft['c'] ?>)</option>
                        <?php endforeach; ?>
                        <?php if (!$templateKnown): ?><option value="<?= e($f['template']) ?>" selected><?= e(templateDisplayName($f['template'])) ?> (0)</option><?php endif; ?>
                    </select>

                    <select name="tag" class="user-select" aria-label="<?= et('Tag') ?>" data-autosubmit>
                        <option value=""><?= et('All tags') ?></option>
                        <option value="none" <?= $f['tag'] === 'none' ? 'selected' : '' ?>><?= et('Without tag') ?></option>
                        <?php foreach ($facetTags as $tg): ?>
                        <option value="<?= (int)$tg['id'] ?>" <?= ($f['tag'] === (string)$tg['id']) ? 'selected' : '' ?>><?= e($tg['name']) ?> (<?= (int)$tg['c'] ?>)</option>
                        <?php endforeach; ?>
                    </select>

                    <select name="source" class="user-select" aria-label="<?= et('Source') ?>" data-autosubmit>
                        <option value=""><?= et('All sources') ?></option>
                        <?php foreach (['manual', 'csv', 'ldap'] as $src): ?>
                        <option value="<?= $src ?>" <?= $f['source'] === $src ? 'selected' : '' ?>><?= e(sourceLabel($src)) ?></option>
                        <?php endforeach; ?>
                    </select>

                    <select name="status" class="user-select" aria-label="<?= et('Status') ?>" data-autosubmit>
                        <option value=""><?= et('Active and inactive') ?></option>
                        <option value="active" <?= $f['status'] === 'active' ? 'selected' : '' ?>><?= et('Active only') ?> (<?= $facetStatus['active'] ?>)</option>
                        <option value="inactive" <?= $f['status'] === 'inactive' ? 'selected' : '' ?>><?= et('Inactive only') ?> (<?= $facetStatus['inactive'] ?>)</option>
                        <option value="duplicate" <?= $f['status'] === 'duplicate' ? 'selected' : '' ?>><?= et('Duplicate addresses') ?> (<?= $facetStatus['duplicate'] ?>)</option>
                        <?php if ($is_admin): ?>
                        <option value="foreign" <?= $f['status'] === 'foreign' ? 'selected' : '' ?>><?= et('Another person\'s address') ?> (<?= $facetStatus['foreign'] ?>)</option>
                        <?php endif; ?>
                    </select>

                    <select name="sort" class="user-select" aria-label="<?= et('Sort by') ?>" data-autosubmit>
                        <?php foreach ($sortOptions as $key => $opt): ?>
                        <option value="<?= e($key) ?>" <?= $f['sort'] === $key ? 'selected' : '' ?>><?= e($opt['label']) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
            </form>
        </div>

        <div class="select-all-bar">
            <input type="checkbox" id="selectAll" class="sig-checkbox">
            <label for="selectAll"><?= et('Select All visible') ?></label>
        </div>

        <form id="bulkBar" class="bulk-bar" method="POST" action="all_signatures.php?<?= e($filterQS) ?>">
            <?= csrfField() ?>
            <input type="hidden" name="action" id="bulkAction" value="">
            <strong id="bulkCount" class="bulk-count"></strong>
            <select name="template" id="bulkTemplate" aria-label="<?= et('Template') ?>">
                <?php foreach ($allTemplates as $tpl): ?>
                <option value="<?= e($tpl) ?>"><?= e(templateDisplayName($tpl)) ?></option>
                <?php endforeach; ?>
            </select>
            <button type="button" class="btn btn-sm btn-secondary" data-bulk="bulk_template" data-confirm="<?= et('Change the template of the selected signatures?') ?>"><i class="fas fa-file-code" aria-hidden="true"></i> <?= et('Change template') ?></button>
            <span class="toolbar-divider" aria-hidden="true"></span>
            <input type="hidden" name="active" id="bulkActive" value="">
            <button type="button" class="btn btn-sm btn-secondary" data-bulk="bulk_active" data-active="1"><i class="fas fa-toggle-on" aria-hidden="true"></i> <?= et('Activate') ?></button>
            <button type="button" class="btn btn-sm btn-secondary" data-bulk="bulk_active" data-active="0" data-confirm="<?= et('Deactivate the selected signatures? The agents and Gmail no longer receive them; the signatures already installed are normally left unchanged.') ?>"><i class="fas fa-toggle-off" aria-hidden="true"></i> <?= et('Deactivate') ?></button>
            <?php if ($is_admin): ?>
            <span class="toolbar-divider" aria-hidden="true"></span>
            <select name="tag_id" id="bulkTag" aria-label="<?= et('Tag') ?>">
                <option value=""><?= et('Choose a tag') ?></option>
                <?php foreach ($facetTags as $tg): ?>
                <option value="<?= (int)$tg['id'] ?>"><?= e($tg['name']) ?></option>
                <?php endforeach; ?>
            </select>
            <input type="hidden" name="mode" id="bulkMode" value="add">
            <button type="button" class="btn btn-sm btn-secondary" data-bulk="bulk_tag" data-mode="add"><i class="fas fa-tag" aria-hidden="true"></i> <?= et('Add tag') ?></button>
            <button type="button" class="btn btn-sm btn-secondary" data-bulk="bulk_tag" data-mode="remove"><i class="fas fa-eraser" aria-hidden="true"></i> <?= et('Remove tag') ?></button>
            <?php endif; ?>
        </form>

        <div class="signature-list" id="signatureListContainer">
            <?php if ($signatures): ?>
            <?php $renderRows(); ?>
            <?php else: ?>
            <div class="empty-state"><i class="fas fa-folder-open empty-icon" aria-hidden="true"></i><p><?= et('No signatures found.') ?></p></div>
            <?php endif; ?>
        </div>

        <div class="infinite-spinner" id="infiniteLoader"><i class="fas fa-spinner fa-spin fa-2x" aria-hidden="true"></i><div><?= et('Loading more...') ?></div></div>
        <div id="sentinel"></div>
        <div class="end-of-results" id="endOfResults"><?= et('All signatures loaded.') ?></div>
    </section>
</main>

<!-- Signature viewer: one signature at a time with previous/next arrows. Filled
     by js/signature-viewer.js; every value is inserted as text, the signature
     itself only into the sandboxed frame. -->
<div id="sigViewer" class="modal-overlay" role="dialog" aria-modal="true" aria-labelledby="svTitle">
    <div class="modal-box sv-box">
        <div class="modal-header">
            <h3 id="svTitle" class="sv-title">
                <span><i class="fas fa-images" aria-hidden="true"></i> <?= et('Preview') ?></span>
                <span class="count-badge sv-counter" id="svCounter" aria-live="polite"></span>
            </h3>
            <button type="button" class="close-modal-btn" data-sv="close" aria-label="<?= et('Close') ?>">&times;</button>
        </div>
        <div class="sv-stage" id="svStage">
            <button type="button" class="sv-nav sv-prev" data-sv="prev" aria-label="<?= et('Previous signature') ?>" title="<?= et('Previous signature') ?>"><i class="fas fa-chevron-left" aria-hidden="true"></i></button>
            <div class="sv-frame-wrap"><iframe id="svFrame" class="sv-frame" sandbox="" referrerpolicy="no-referrer" title="<?= et('Preview') ?>"></iframe></div>
            <button type="button" class="sv-nav sv-next" data-sv="next" aria-label="<?= et('Next signature') ?>" title="<?= et('Next signature') ?>"><i class="fas fa-chevron-right" aria-hidden="true"></i></button>
            <div class="sv-loading" id="svLoading" aria-hidden="true"><i class="fas fa-spinner fa-spin fa-2x"></i></div>
            <div class="sv-error" id="svError" role="alert"></div>
        </div>
        <div class="sv-info">
            <div class="sv-info-main">
                <strong id="svName"></strong>
                <span id="svInactive" class="inactive-badge" hidden><i class="fas fa-circle-pause" aria-hidden="true"></i> <?= et('Inactive') ?></span>
                <span id="svOwner" class="owner-badge"><i class="fas fa-user" aria-hidden="true"></i> <span></span></span>
                <button type="button" id="svSync" class="sync-badge sync-grey" data-sv="sync" title="<?= et('Sync status') ?>"><span class="sync-dot"></span><span></span></button>
                <span id="svTags" class="sv-tags"></span>
            </div>
            <div class="sv-info-sub" id="svMeta"></div>
        </div>
        <div class="modal-footer sv-footer">
            <div class="sv-width" role="group" aria-label="<?= et('Preview width') ?>">
                <button type="button" data-sv="desktop" aria-pressed="true"><i class="fas fa-desktop" aria-hidden="true"></i> <?= et('Desktop') ?></button>
                <button type="button" data-sv="mobile" aria-pressed="false"><i class="fas fa-mobile-alt" aria-hidden="true"></i> <?= et('Mobile') ?></button>
            </div>
            <span class="sv-hint"><i class="far fa-keyboard" aria-hidden="true"></i> <?= et('Use the arrow keys to browse.') ?></span>
            <span class="sv-actions">
                <button type="button" class="btn btn-sm btn-secondary" data-sv="copy" title="<?= et('Copies the signature as formatted text, ready to paste into the signature settings of Outlook, Outlook on the web or Gmail.') ?>"><i class="fas fa-copy" aria-hidden="true"></i> <?= et('Copy signature') ?></button>
                <a id="svDownload" class="btn btn-sm btn-primary" href="#"><i class="fas fa-download" aria-hidden="true"></i> <?= et('Download') ?></a>
                <button type="button" class="btn btn-sm btn-secondary" data-sv="close"><?= et('Close') ?></button>
            </span>
        </div>
    </div>
</div>

<div id="syncModal" class="modal-overlay" role="dialog" aria-modal="true" aria-labelledby="syncModalTitle">
    <div class="modal-box modal-box--medium">
        <div class="modal-header">
            <h3 id="syncModalTitle"><i class="fas fa-rotate" aria-hidden="true"></i> <?= et('Sync status') ?>: <span id="syncModalName"></span></h3>
            <button type="button" class="close-modal-btn" data-close-modal aria-label="<?= et('Close') ?>">&times;</button>
        </div>
        <div class="modal-body modal-body--scroll">
            <p id="syncModalSummary" class="sync-summary"></p>
            <p id="syncModalEmpty" class="sync-empty" hidden><?= et('No agent has reported syncing this signature yet.') ?></p>
            <table class="sync-table" id="syncModalTable">
                <thead><tr><th><?= et('Device') ?></th><th><?= et('Status') ?></th><th><?= et('Last report') ?></th><th><?= et('Agent') ?></th></tr></thead>
                <tbody></tbody>
            </table>
            <p class="sync-note"><?= et('"Out of date" means the signature, its template or the company details changed after this device last applied it. The device catches up on its next agent run.') ?></p>
        </div>
    </div>
</div>

<div id="editModal" class="modal-overlay" role="dialog" aria-modal="true" aria-labelledby="editModalTitle">
    <div class="modal-box modal-box--narrow">
        <div class="modal-header">
            <h3 id="editModalTitle"><i class="fas fa-pen" aria-hidden="true"></i> <?= et('Edit signature') ?></h3>
            <button type="button" class="close-modal-btn" data-close-modal aria-label="<?= et('Close') ?>">&times;</button>
        </div>
        <form id="editForm" method="POST" action="all_signatures.php?<?= e($filterQS) ?>">
            <?= csrfField() ?>
            <input type="hidden" name="action" value="update_one">
            <input type="hidden" name="id" id="edit_id" value="">
            <div class="modal-body modal-body--scroll">
                <div id="editLdapWarning" class="edit-warning" hidden>
                    <i class="fas fa-triangle-exclamation" aria-hidden="true"></i> <?= et('This signature came from an LDAP import. The next import may overwrite your changes if this field is still mapped there.') ?>
                </div>
                <div class="edit-fields">
                    <label class="edit-field"><span class="field-label"><?= et('Name') ?></span>
                        <input type="text" name="name" id="edit_name" maxlength="100" required class="edit-input"></label>
                    <label class="edit-field"><span class="field-label"><?= et('Role') ?><?= signatureFieldRequired('role') ? '' : $optional ?></span>
                        <input type="text" name="role" id="edit_role" maxlength="100" class="edit-input"<?= signatureFieldRequired('role') ? ' required' : '' ?>></label>
                    <label class="edit-field"><span class="field-label"><?= et('Email') ?></span>
                        <input type="email" name="email" id="edit_email" maxlength="254" required class="edit-input"></label>
                    <label class="edit-field"><span class="field-label"><?= et('Phone') ?><?= signatureFieldRequired('phone') ? '' : $optional ?></span>
                        <input type="text" name="phone" id="edit_phone" maxlength="30" class="edit-input"<?= signatureFieldRequired('phone') ? ' required' : '' ?>></label>
                    <label class="edit-field"><span class="field-label"><?= et('Mobile Number') ?><?= $optional ?></span>
                        <input type="text" name="mobile" id="edit_mobile" maxlength="30" class="edit-input"></label>
                    <label class="edit-field"><span class="field-label"><?= e(customFieldLabel()) ?><?= $optional ?></span>
                        <input type="text" name="custom" id="edit_custom" maxlength="<?= (int)SIGNATURE_CUSTOM_MAX ?>" class="edit-input"></label>
                    <label class="edit-field"><span class="field-label"><?= et('Template') ?></span>
                        <select name="template" id="edit_template" class="user-select">
                            <?php foreach ($allTemplates as $tpl): ?>
                            <option value="<?= e($tpl) ?>"><?= e(templateDisplayName($tpl)) ?></option>
                            <?php endforeach; ?>
                        </select></label>
                    <?php if ($is_admin): ?>
                    <div class="edit-field">
                        <span class="field-label"><?= et('Tags') ?></span>
                        <div class="edit-tags">
                            <?php foreach ($facetTags as $tg): ?>
                            <label class="edit-tag"><input type="checkbox" name="tags[]" class="edit-tag-check" value="<?= (int)$tg['id'] ?>"> <?= e($tg['name']) ?></label>
                            <?php endforeach; ?>
                            <?php if (!$facetTags): ?><span class="muted-note"><?= et('No tags yet.') ?></span><?php endif; ?>
                        </div>
                    </div>
                    <?php endif; ?>
                </div>
            </div>
            <div class="modal-footer modal-footer--actions">
                <button type="button" class="btn btn-sm btn-secondary" data-close-modal><?= et('Cancel') ?></button>
                <button type="submit" class="btn btn-sm btn-primary"><i class="fas fa-save" aria-hidden="true"></i> <?= et('Save') ?></button>
            </div>
        </form>
    </div>
</div>

<div id="progressModal" class="modal-overlay modal-overlay--top" role="dialog" aria-modal="true" aria-labelledby="progressModalTitle">
    <div class="modal-box modal-box--small">
        <div class="modal-header">
            <h3 id="progressModalTitle"><i class="fas fa-paper-plane" aria-hidden="true"></i> <?= et('Sending Emails...') ?></h3>
        </div>
        <div class="modal-body progress-body">
            <div class="progress-track"><div id="progressBarFill" class="progress-fill"></div></div>
            <div class="progress-info">
                <span id="progressText"><?= et('Initializing...') ?></span>
                <span id="progressPercent">0%</span>
            </div>
            <div id="progressLog" class="progress-log" aria-live="polite"><div>&gt; <?= et('Ready to start...') ?></div></div>
        </div>
        <div class="modal-footer modal-footer--split">
            <button type="button" id="btnCancelProgress" class="btn btn-sm btn-danger"><i class="fas fa-stop-circle" aria-hidden="true"></i> <span class="btn-label"><?= et('Cancel') ?></span></button>
            <button type="button" id="btnCloseProgress" class="btn btn-sm btn-secondary btn-disabled"><?= et('Close') ?></button>
        </div>
    </div>
</div>

<form id="deleteAllForm" method="POST" action="all_signatures.php?<?= e($filterQS) ?>" hidden>
    <?= csrfField() ?>
    <input type="hidden" name="action" value="delete_all">
    <input type="hidden" name="expected_total" value="<?= (int)$totalSignatures ?>">
</form>

<form id="deleteSelectedForm" method="POST" action="all_signatures.php?<?= e($filterQS) ?>" hidden>
    <?= csrfField() ?>
    <input type="hidden" name="action" value="delete_selected">
</form>

<?= jsonDataBlock('allSignaturesConfig', $pageConfig) ?>
<?= jsonDataBlock('sigViewerConfig', $viewerConfig) ?>
<script src="<?= e(assetUrl('js/alerts.js')) ?>"></script>
<script src="<?= e(assetUrl('js/post-action.js')) ?>"></script>
<script src="<?= e(assetUrl('js/safe-html.js')) ?>"></script>
<script src="<?= e(assetUrl('js/copy-signature.js')) ?>"></script>
<script src="<?= e(assetUrl('js/all-signatures.js')) ?>"></script>
<script src="<?= e(assetUrl('js/signature-viewer.js')) ?>"></script>
</body>
</html>
