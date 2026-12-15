<?php
/**
 * admin_ldap.php - LDAP / Active Directory IMPORT of signatures (read-only, no LDAP login).
 *
 * Workflow: configure -> test connection -> preview -> choose entries, target user
 * and template -> import. Only signatures are created; no user accounts.
 * Nothing is written before the administrator has seen the preview.
 *
 * Every action is POST + CSRF, administrators and technicians only. The page
 * contains no inline script (CSP_STRICT_SCRIPTS): behaviour lives in
 * js/ldap-import.js and js/tag-picker.js.
 */
define('CSP_STRICT_SCRIPTS', true);
require_once 'includes/config.php';
require_once 'includes/LdapService.php';
require_once 'includes/LdapImporter.php';
require_once 'includes/ldap_schedule.php';
require_once 'includes/tag_picker.php';
requireStaff();

$admin_id = (int)$_SESSION['user_id'];
$ldap_available = function_exists('ldap_connect');
$message = popFlash('success');
$error = popFlash('error');
$importResult = json_decode(popFlash('ldap_result'), true); // summary of the last import (green panel)
if (!is_array($importResult)) {
    $importResult = null;
}
$plan_token = '';
$view = null; // the preview, see ldapBuildView()

$cfg = LdapConfig::load($db);
LdapPreviewStore::purge();

/**
 * Data of the preview page for the stored directory rows and the chosen target
 * user, template and selection.
 */
function ldapBuildView(SQLite3 $db, LdapImporter $importer, array $stored, array $in, array $cfg, int $adminId, array $selection): array
{
    $target = $importer->normalizeTarget((string)($in['target'] ?? ''))
        ?? $importer->normalizeTarget((string)$cfg['target'])
        ?? (string)$adminId;
    $template = isValidTemplateName($in['template'] ?? '') ? (string)$in['template'] : '';
    $applyTemplate = ($in['apply_template'] ?? '0') === '1';

    $ev = $importer->evaluate($stored['rows'], $target, $template, $applyTemplate);
    return [
        'rows' => $ev['rows'], 'counts' => $ev['counts'], 'truncated' => !empty($stored['truncated']),
        'target' => $target, 'template' => $template, 'apply_template' => $applyTemplate,
        'selected' => $selection, 'tag' => resolveImportTagChoice($db, $in),
    ];
}

/** "3,7,12" -> [3, 7, 12] (one field instead of one input per row: max_input_vars!) */
function ldapParseSelection($raw): array
{
    if (!is_string($raw) || !preg_match('/^\d+(,\d+)*$/', $raw)) {
        return [];
    }
    return array_values(array_unique(array_map('intval', explode(',', $raw))));
}

// ---------------------------------------------------------------------
// ACTIONS (POST + CSRF)
// ---------------------------------------------------------------------
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    requireCsrf();
    $action = (string)($_POST['action'] ?? '');

    switch ($action) {
        case 'save':
            [$newCfg, $errors] = LdapConfig::fromInput($_POST, $cfg['bind_pass'], $cfg);
            if ($errors) {
                $error = implode(' ', $errors);
                $cfg = $newCfg; // show what was entered
                break;
            }
            LdapConfig::save($db, $newCfg);
            logSecurityEventToDB($db, 'LDAP_CONFIG_SAVED', $admin_id, 'Host: ' . $newCfg['host']);
            $savedMessage = t('LDAP settings saved.');
            // The scheduled import only follows settings an administrator approved.
            // An administrator saving here approves them; a technician's change
            // pauses the schedule until an administrator confirms.
            $savedCfg = LdapConfig::load($db);
            if (isAdmin()) {
                LdapSchedule::approveConfig($db, $savedCfg);
            } elseif (LdapSchedule::settings($db)['enabled'] && !LdapSchedule::configApproved($db, $savedCfg)) {
                logSecurityEventToDB($db, 'LDAP_SCHEDULE_PAUSED', $admin_id, 'LDAP settings changed by a technician');
                $savedMessage .= ' ' . t('The scheduled import is paused until an administrator approves the new settings.');
            }
            setFlash('success', $savedMessage);
            header('Location: admin_ldap.php');
            exit;

        case 'reset_config':
            // Back to the defaults: settings and service-account password are
            // deleted, and so are open previews (they hold directory data).
            LdapConfig::reset($db);
            LdapPreviewStore::purge(true);
            LdapSchedule::disable($db);   // no scheduled run against a deleted configuration
            logSecurityEventToDB($db, 'LDAP_CONFIG_DELETED', $admin_id, 'LDAP configuration reset to defaults');
            setFlash('success', t('The LDAP configuration was deleted. All settings are back to their defaults.'));
            header('Location: admin_ldap.php');
            exit;

        case 'test':
        case 'preview':
            if (!$ldap_available) {
                $error = t('The PHP "ldap" extension is not installed on this server.');
            } elseif (!checkRateLimit('ldap_run', 20, 600, 'uid:' . $admin_id)) {
                $error = t('Too many LDAP requests. Please wait a few minutes.');
            } elseif ($cfg['host'] === '' || $cfg['base_dn'] === '') {
                $error = t('Please save the connection settings first.');
            } else {
                try {
                    $service = new LdapService($cfg);
                    $importer = new LdapImporter($db, $cfg);
                    if ($action === 'test') {
                        $sample = $service->search($cfg['base_dn'], $cfg['user_filter'], $importer->requestedAttributes(), 5);
                        $message = t('Connection successful. The filter returned entries (sample of up to 5 read: {count}).', ['count' => count($sample)]);
                    } else {
                        $stored = $importer->fetchRows($service);
                        $plan_token = LdapPreviewStore::save($stored, $admin_id);
                        $view = ldapBuildView($db, $importer, $stored, [], $cfg, $admin_id, []);
                        logSecurityEventToDB($db, 'LDAP_PREVIEW', $admin_id, 'Entries: ' . $view['counts']['total']);
                    }
                } catch (Exception $e) {
                    error_log('LDAP error: ' . $e->getMessage());
                    $error = t('LDAP error: {message}', ['message' => $e->getMessage()]);
                }
            }
            break;

        case 'retarget':
        case 'apply':
            // Both work on the stored preview rows; the directory is not asked again.
            $plan_token = (string)($_POST['plan_token'] ?? '');
            $stored = LdapPreviewStore::load($plan_token, $admin_id);
            if ($stored === null) {
                setFlash('error', t('The preview has expired. Please run the preview again.'));
                header('Location: admin_ldap.php');
                exit;
            }
            $importer = new LdapImporter($db, $cfg);
            $view = ldapBuildView($db, $importer, $stored, $_POST, $cfg, $admin_id, ldapParseSelection($_POST['selected'] ?? ''));
            if ($action === 'retarget') {
                break;
            }

            // Only rows that are really importable can be selected.
            $importable = [];
            foreach ($view['rows'] as $r) {
                if ($r['action'] !== LdapImporter::ACTION_SKIP) {
                    $importable[$r['idx']] = true;
                }
            }
            $view['selected'] = array_values(array_filter($view['selected'], static function ($i) use ($importable) {
                return isset($importable[$i]);
            }));

            if ($view['tag']['error'] !== '') {
                $error = $view['tag']['error'];
            } elseif (!$view['selected']) {
                $error = t('No entries selected.');
            } else {
                try {
                    $tagId = applyImportTagChoice($db, $view['tag']);
                    $result = $importer->applyPlan($stored['rows'], $view['target'], $view['template'], $view['apply_template'], $view['selected'], $tagId);
                    LdapPreviewStore::delete($plan_token);
                    $rule = $result['rule'];
                    unset($result['rule']);
                    logSecurityEventToDB($db, 'LDAP_IMPORT', $admin_id, (string)json_encode($result + ['target' => $view['target'], 'tag' => $tagId]));
                    logAddressRule($db, $admin_id, 'LDAP import', $rule);
                    setFlash('ldap_result', (string)json_encode($result + ['tag_name' => importTagName($db, $tagId),
                        'address' => addressRuleMessage($rule)], JSON_UNESCAPED_UNICODE));
                    header('Location: admin_ldap.php');
                    exit;
                } catch (Exception $e) {
                    error_log('LDAP import failed: ' . $e->getMessage());
                    $error = t('The import failed and was rolled back. See the PHP error log.');
                }
            }
            break;

        case 'cancel':
            LdapPreviewStore::delete((string)($_POST['plan_token'] ?? ''));
            header('Location: admin_ldap.php');
            exit;
    }
}

// ---------------------------------------------------------------------
// PAGE DATA
// ---------------------------------------------------------------------
// Active users the signatures can be assigned to.
$assignableUsers = [];
$res = $db->query("SELECT id, username, full_name FROM users WHERE is_active = 1 ORDER BY LOWER(COALESCE(NULLIF(full_name, ''), username)), username");
while ($u = $res->fetchArray(SQLITE3_ASSOC)) {
    $assignableUsers[(int)$u['id']] = trim((string)$u['full_name']) !== '' && $u['full_name'] !== $u['username']
        ? $u['full_name'] . ' (' . $u['username'] . ')' : $u['username'];
}
$templates = listSignatureTemplates();

// Settings and texts of js/ldap-import.js (JSON data block, never executed).
$presets = [];
foreach (LdapConfig::PRESETS as $key => $preset) {
    $presets[$key] = array_diff_key($preset, ['label' => 1]);
}
$pageConfig = [
    'presets' => $presets,
    'i18n' => [
        'selected'      => t('{selected} of {total} selected'),
        'confirm'       => t('Import {count} signatures now?'),
        'confirmDetail' => t('New: {new}, to update: {update}, unchanged: {unchanged}'),
    ],
];

$statusLabel = ['create' => t('New'), 'update' => t('To update'), 'unchanged' => t('Unchanged'), 'skip' => t('Skipped')];
$sortable = [1 => t('Status'), 2 => t('Name'), 3 => t('Email'), 4 => t('Role'), 5 => t('Phone'), 6 => t('Assigned to')];

/** One "<select>" option list of the target users. */
function ldapTargetOptions(array $users, string $selected, int $fallbackId): string
{
    $html = '<option value="auto"' . ($selected === 'auto' ? ' selected' : '') . '>' . et('Automatically by email address') . '</option>';
    foreach ($users as $uid => $label) {
        $isSel = $selected === (string)$uid || ($selected === '' && $uid === $fallbackId);
        $html .= '<option value="' . (int)$uid . '"' . ($isSel ? ' selected' : '') . '>' . e($label) . '</option>';
    }
    return $html;
}

/** One "<select>" option list of the templates ("" = system default). */
function ldapTemplateOptions(array $templates, string $selected): string
{
    $html = '<option value="">' . et('System default') . '</option>';
    foreach ($templates as $file) {
        $html .= '<option value="' . e($file) . '"' . ($selected === $file ? ' selected' : '') . '>' . e(templateDisplayName($file)) . '</option>';
    }
    return $html;
}
?>
<!DOCTYPE html>
<html lang="<?= e(currentLang()) ?>" dir="<?= e(langDir()) ?>">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title><?= et('LDAP Import') ?> - SubSignature</title>
<?= i18nHead() ?>
<script src="<?= e(assetUrl('js/theme.js')) ?>"></script>
<link rel="stylesheet" href="<?= e(assetUrl('css/theme.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/style.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/all.min.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/transfer.css')) ?>">
<?= csrfMeta() ?>
</head>
<body>

<?php include __DIR__ . '/includes/sidebar.php'; ?>

<main class="main-content">
    <header class="page-header">
        <h2><?= et('LDAP / Active Directory Import') ?></h2>
        <p><?= et('Create signatures from your directory data (name, role, email, phone) and assign them to a user. No user accounts are created.') ?></p>
    </header>
    <?= subsigSectionTabs('transfer') ?>

    <?php $schedule = LdapSchedule::settings($db); ?>
    <p class="ldap-schedule-note">
        <i class="fas fa-clock-rotate-left" aria-hidden="true"></i>
        <?php if ($schedule['enabled']): ?>
        <?= et('Scheduled import: on ({interval}).', ['interval' => LdapSchedule::intervalLabel($schedule['interval'])]) ?>
        <?php else: ?>
        <?= et('Scheduled import: off.') ?>
        <?php endif; ?>
        <?php if (isAdmin()): ?>
        <a href="admin_config.php#cfg-ldap-schedule"><?= et('Settings') ?></a>
        <?php endif; ?>
    </p>

    <?php if ($importResult !== null): ?>
    <div class="import-success" role="status">
        <h3><i class="fas fa-check-circle" aria-hidden="true"></i> <?= et('Import successful') ?></h3>
        <div class="stat-row stat-row--flush">
            <div class="stat-box"><strong class="is-new"><?= (int)($importResult['created'] ?? 0) ?></strong><span><?= et('Signatures created') ?></span></div>
            <div class="stat-box"><strong class="is-update"><?= (int)($importResult['updated'] ?? 0) ?></strong><span><?= et('Updated') ?></span></div>
            <div class="stat-box"><strong><?= (int)($importResult['unchanged'] ?? 0) ?></strong><span><?= et('Unchanged') ?></span></div>
            <?php if ((int)($importResult['replaced'] ?? 0) > 0): ?>
            <div class="stat-box"><strong><?= (int)$importResult['replaced'] ?></strong><span><?= et('Older signatures deactivated') ?></span></div>
            <?php endif; ?>
            <?php if ((string)($importResult['tag_name'] ?? '') !== ''): ?>
            <div class="stat-box"><strong><?= (int)($importResult['tagged'] ?? 0) ?></strong><span><?= et('Tagged') ?>: <?= e((string)$importResult['tag_name']) ?></span></div>
            <?php endif; ?>
        </div>
        <?php if ((string)($importResult['address'] ?? '') !== '' && (int)($importResult['replaced'] ?? 0) === 0): ?>
        <p class="form-hint"><?= e((string)$importResult['address']) ?></p>
        <?php endif; ?>
        <p><a href="all_signatures.php?source=ldap"><i class="fas fa-list-ul" aria-hidden="true"></i> <?= et('View Signatures') ?></a></p>
    </div>
    <?php endif; ?>
    <?= flashAlerts($message, $error) ?>
    <?php if (!$ldap_available): ?>
    <div class="warn-box"><i class="fas fa-exclamation-triangle" aria-hidden="true"></i>
        <?= eth('The PHP {ext} extension is not installed. You can edit and save the settings, but test and import are disabled (Debian/Ubuntu: {cmd}).', ['ext' => '<code>ldap</code>', 'cmd' => '<code>apt install php-ldap</code>']) ?>
    </div>
    <?php endif; ?>

    <?php if ($view !== null): ?>
    <section class="card card--spaced">
        <div class="card-header"><h3><i class="fas fa-clipboard-list" aria-hidden="true"></i> <?= et('Import Preview') ?></h3></div>
        <div class="card-pad">
            <div class="stat-row">
                <div class="stat-box"><strong><?= (int)$view['counts']['total'] ?></strong><span><?= et('Directory entries') ?></span></div>
                <div class="stat-box"><strong class="is-new"><?= (int)$view['counts']['create'] ?></strong><span><?= et('New signatures') ?></span></div>
                <div class="stat-box"><strong class="is-update"><?= (int)$view['counts']['update'] ?></strong><span><?= et('To update') ?></span></div>
                <div class="stat-box"><strong><?= (int)$view['counts']['unchanged'] ?></strong><span><?= et('Unchanged') ?></span></div>
                <div class="stat-box"><strong class="is-skip"><?= (int)$view['counts']['skip'] ?></strong><span><?= et('Skipped') ?></span></div>
            </div>

            <?php if ($view['truncated']): ?>
            <div class="warn-box"><?= et('Only the first {max} directory entries are shown. Narrow the user filter or the base DN to reach the others.', ['max' => LdapImporter::MAX_ENTRIES]) ?></div>
            <?php endif; ?>

            <form method="POST" action="admin_ldap.php" id="planForm">
                <?= csrfField() ?>
                <input type="hidden" name="plan_token" value="<?= e($plan_token) ?>">
                <input type="hidden" name="selected" id="selectedField" value="">

                <div class="form-group-grid form-group-grid--top">
                    <div>
                        <label class="form-label" for="planTarget"><?= et('Assign signatures to') ?></label>
                        <select name="target" id="planTarget" class="form-input" data-retarget><?= ldapTargetOptions($assignableUsers, $view['target'], $admin_id) ?></select>
                        <span class="form-hint"><?= et('Automatic: each signature goes to the user with the same email address; entries without a matching user are skipped.') ?></span>
                    </div>
                    <div>
                        <label class="form-label" for="planTemplate"><?= et('Template') ?></label>
                        <select name="template" id="planTemplate" class="form-input" data-retarget><?= ldapTemplateOptions($templates, $view['template']) ?></select>
                        <label class="check-line">
                            <input type="hidden" name="apply_template" value="0">
                            <input type="checkbox" name="apply_template" value="1" id="planApplyTemplate" data-retarget<?= $view['apply_template'] ? ' checked' : '' ?>>
                            <?= et('Also apply the template to signatures that already exist') ?>
                        </label>
                    </div>
                </div>

                <div class="field-block">
                    <label class="form-label"><?= et('Tag for imported signatures') ?></label>
                    <?= renderTagPicker($db, $view['tag'], 'form-input') ?>
                    <span class="form-hint"><?= et('Optional. Put a tag on every imported signature so you can filter them later.') ?></span>
                </div>

                <div class="plan-toolbar">
                    <input type="search" id="planFilter" class="form-input plan-filter" placeholder="<?= et('Filter by name or email') ?>" aria-label="<?= et('Filter by name or email') ?>" autocomplete="off">
                    <button type="button" class="btn btn-secondary btn-sm" data-select="all"><?= et('Select all') ?></button>
                    <button type="button" class="btn btn-secondary btn-sm" data-select="changes"><?= et('Only new and changed') ?></button>
                    <button type="button" class="btn btn-secondary btn-sm" data-select="none"><?= et('Deselect all') ?></button>
                    <span class="form-hint plan-count" id="selectedCount" aria-live="polite"></span>
                </div>

                <div class="plan-scroll">
                    <table class="plan-table" id="planTable">
                        <thead><tr>
                            <th class="col-check"><span class="sr-only"><?= et('Select') ?></span></th>
                            <?php foreach ($sortable as $col => $label): ?>
                            <th aria-sort="none" data-col="<?= $col ?>"><button type="button" class="sort-btn" data-sort-col="<?= $col ?>"><?= e($label) ?> <span class="sort-ind" aria-hidden="true">&#8693;</span></button></th>
                            <?php endforeach; ?>
                            <th><?= et('Note') ?></th>
                        </tr></thead>
                        <tbody>
                        <?php $selectedSet = array_flip($view['selected']); ?>
                        <?php foreach ($view['rows'] as $r): ?>
                            <tr data-idx="<?= (int)$r['idx'] ?>" data-action="<?= e($r['action']) ?>"
                                data-search="<?= e(mb_strtolower($r['name'] . ' ' . $r['email'] . ' ' . $r['username'], 'UTF-8')) ?>">
                                <td><input type="checkbox" class="row-check"<?= $r['action'] === 'skip' ? ' disabled' : (isset($selectedSet[$r['idx']]) ? ' checked' : '') ?> aria-label="<?= et('Select') ?>: <?= e($r['name']) ?>"></td>
                                <td><span class="plan-badge plan-<?= e($r['action']) ?>"><?= e($statusLabel[$r['action']] ?? $r['action']) ?></span></td>
                                <td><?= e($r['name']) ?></td>
                                <td dir="ltr" class="cell-ltr"><?= e($r['email']) ?></td>
                                <td><?= e($r['role']) ?></td>
                                <td dir="ltr" class="cell-ltr"><?= e($r['phone']) ?><?php if (!empty($r['mobile'])): ?><br><small class="cell-sub"><?= et('Mobile') ?>: <?= e($r['mobile']) ?></small><?php endif; ?></td>
                                <td><?= e($r['user']) ?></td>
                                <td class="cell-reason<?= $r['reason'] === '' && (string)($r['note'] ?? '') !== '' ? ' cell-note' : '' ?>"><?= e($r['reason'] !== '' ? $r['reason'] : (string)($r['note'] ?? '')) ?></td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>

                <div class="actions-row">
                    <button type="submit" name="action" value="apply" class="btn btn-primary" id="applyBtn" disabled><i class="fas fa-check" aria-hidden="true"></i> <?= et('Import selected') ?></button>
                    <button type="submit" name="action" value="retarget" class="btn btn-secondary" id="retargetBtn"><i class="fas fa-sync-alt" aria-hidden="true"></i> <?= et('Update preview') ?></button>
                    <button type="submit" name="action" value="cancel" class="btn btn-secondary"><?= et('Cancel') ?></button>
                </div>
            </form>
        </div>
    </section>
    <?php endif; ?>

    <form method="POST" action="admin_ldap.php" id="ldapForm" data-unsaved-warning>
        <?= csrfField() ?>

        <div class="config-grid">
            <section class="config-card">
                <h3 id="ldap-connection" class="settings-anchor"><i class="fas fa-network-wired" aria-hidden="true"></i> <?= et('Connection') ?></h3>

                <div class="form-group-grid">
                    <div>
                        <label class="form-label" for="preset"><?= et('Directory type') ?></label>
                        <select name="preset" id="preset" class="form-input">
                            <?php foreach (LdapConfig::PRESETS as $key => $preset): ?>
                            <option value="<?= e($key) ?>"<?= $cfg['preset'] === $key ? ' selected' : '' ?>><?= e($preset['label']) ?></option>
                            <?php endforeach; ?>
                            <option value="custom"<?= $cfg['preset'] === 'custom' ? ' selected' : '' ?>><?= et('Custom') ?></option>
                        </select>
                    </div>
                    <div>
                        <label class="form-label" for="encryption"><?= et('Encryption') ?></label>
                        <select name="encryption" id="encryption" class="form-input">
                            <option value="ldaps"<?= $cfg['encryption'] === 'ldaps' ? ' selected' : '' ?>><?= et('LDAPS (TLS, recommended)') ?></option>
                            <option value="starttls"<?= $cfg['encryption'] === 'starttls' ? ' selected' : '' ?>>STARTTLS</option>
                            <option value="none"<?= $cfg['encryption'] === 'none' ? ' selected' : '' ?>><?= et('None (not recommended)') ?></option>
                        </select>
                    </div>
                </div>

                <div class="form-group-grid">
                    <div>
                        <label class="form-label" for="host"><?= et('Host') ?></label>
                        <input type="text" name="host" id="host" class="form-input" placeholder="<?= et('dc01.example.com') ?>" maxlength="255" value="<?= e($cfg['host']) ?>">
                    </div>
                    <div>
                        <label class="form-label" for="port"><?= et('Port') ?></label>
                        <input type="number" name="port" id="port" class="form-input" min="1" max="65535" value="<?= (int)$cfg['port'] ?>">
                    </div>
                </div>

                <div class="form-group-grid">
                    <div>
                        <label class="form-label" for="verify_cert"><?= et('Server certificate') ?></label>
                        <select name="verify_cert" id="verify_cert" class="form-input">
                            <option value="1"<?= $cfg['verify_cert'] ? ' selected' : '' ?>><?= et('Verify (recommended)') ?></option>
                            <option value="0"<?= !$cfg['verify_cert'] ? ' selected' : '' ?>><?= et('Do not verify (insecure)') ?></option>
                        </select>
                    </div>
                    <div>
                        <label class="form-label" for="ca_file"><?= et('CA file (optional)') ?></label>
                        <input type="text" name="ca_file" id="ca_file" class="form-input" placeholder="<?= et('/etc/ssl/certs/corp-ca.pem') ?>" maxlength="255" value="<?= e($cfg['ca_file']) ?>">
                    </div>
                </div>

                <div class="form-group-grid">
                    <div>
                        <label class="form-label" for="bind_dn"><?= et('Bind DN / user principal') ?></label>
                        <input type="text" name="bind_dn" id="bind_dn" class="form-input" autocomplete="off" placeholder="svc-subsig@example.com" maxlength="512" value="<?= e($cfg['bind_dn']) ?>">
                    </div>
                    <div>
                        <label class="form-label" for="bind_pass"><?= et('Bind password') ?></label>
                        <?php // The stored password is never sent to the browser; empty = keep it. ?>
                        <input type="password" name="bind_pass" id="bind_pass" class="form-input" autocomplete="new-password"
                               placeholder="<?= $cfg['bind_pass'] !== '' ? '•••••••• (' . et('unchanged') . ')' : '' ?>">
                    </div>
                </div>
                <span class="form-hint"><?= et('Use a read-only service account. The password is stored encrypted.') ?></span>

                <div class="field-block field-block--top">
                    <label class="form-label" for="base_dn"><?= et('Base DN') ?></label>
                    <input type="text" name="base_dn" id="base_dn" class="form-input" placeholder="<?= et('OU=Staff,DC=example,DC=com') ?>" maxlength="512" value="<?= e($cfg['base_dn']) ?>">
                </div>
            </section>

            <section class="config-card">
                <h3 id="ldap-mapping" class="settings-anchor"><i class="fas fa-filter" aria-hidden="true"></i> <?= et('Search & attribute mapping') ?></h3>

                <div class="field-block">
                    <label class="form-label" for="user_filter"><?= et('User filter') ?></label>
                    <input type="text" name="user_filter" id="user_filter" class="form-input" maxlength="2000" value="<?= e($cfg['user_filter']) ?>">
                    <span class="form-hint"><?= et('The default for Active Directory skips disabled accounts.') ?></span>
                </div>

                <div class="form-group-grid">
                    <?php
                    $attrFields = [
                        'attr_username' => [t('Username attribute'), ''],
                        'attr_email'    => [t('Email attribute'), ''],
                        'attr_name'     => [t('Full name attribute'), ''],
                        'attr_id'       => [t('Unique ID attribute'), ''],
                        'attr_role'     => [t('Role / title attribute'), t('title')],
                        'attr_phone'    => [t('Phone attribute'), t('telephoneNumber')],
                        'attr_mobile'   => [t('Mobile attribute'), 'mobile'],
                        'attr_custom'   => [t('Attribute for {label}', ['label' => customFieldLabel()]), 'department'],
                    ];
                    ?>
                    <?php foreach ($attrFields as $field => [$label, $placeholder]): ?>
                    <div>
                        <label class="form-label" for="<?= $field ?>"><?= e($label) ?></label>
                        <input type="text" name="<?= $field ?>" id="<?= $field ?>" class="form-input" maxlength="70"<?= $placeholder !== '' ? ' placeholder="' . e($placeholder) . '"' : '' ?> value="<?= e($cfg[$field] ?? '') ?>">
                    </div>
                    <?php endforeach; ?>
                </div>
                <span class="form-hint"><?= eth('Any directory attribute can be mapped (e.g. {examples}). The unique ID keeps imported signatures linked to their directory entry (the DN is used if it is empty).', ['examples' => '<code>mobile</code>, <code>department</code>, <code>co</code>']) ?></span>
                <span class="form-hint"><?= et('Mobile and the optional field: leave the attribute empty to keep the values entered in SubSignature.') ?></span>
            </section>

            <section class="config-card">
                <h3 id="ldap-options" class="settings-anchor"><i class="fas fa-sliders-h" aria-hidden="true"></i> <?= et('Import options') ?></h3>

                <div class="config-item">
                    <div>
                        <h4><label for="cfgTarget"><?= et('Assign signatures to') ?></label></h4>
                        <p><?= et('Preselected in the preview, where it can be changed.') ?></p>
                    </div>
                    <select name="target" id="cfgTarget" class="form-input"><?= ldapTargetOptions($assignableUsers, (string)$cfg['target'], $admin_id) ?></select>
                </div>

                <div class="config-item">
                    <div>
                        <h4><label for="cfgTemplate"><?= et('Template for new signatures') ?></label></h4>
                    </div>
                    <select name="template" id="cfgTemplate" class="form-input"><?= ldapTemplateOptions($templates, (string)$cfg['template']) ?></select>
                </div>

                <p class="form-hint form-hint--block">
                    <?= et('Signatures that were created manually are never changed. Imported signatures are recognised by their directory ID and updated on the next import.') ?>
                </p>
            </section>
        </div>

        <div class="actions-row">
            <button type="submit" name="action" value="save" class="btn btn-primary"><i class="fas fa-save" aria-hidden="true"></i> <?= et('Save settings') ?></button>
            <button type="submit" name="action" value="test" class="btn btn-secondary"<?= $ldap_available ? '' : ' disabled' ?>><i class="fas fa-plug" aria-hidden="true"></i> <?= et('Test connection') ?></button>
            <button type="submit" name="action" value="preview" class="btn btn-success"<?= $ldap_available ? '' : ' disabled' ?>><i class="fas fa-search" aria-hidden="true"></i> <?= et('Preview import') ?></button>
            <button type="submit" name="action" value="reset_config" class="btn btn-danger btn-push-end" formnovalidate
                    data-confirm="<?= et('Delete the whole LDAP configuration (connection, service account and password, filter, attributes)? Imported signatures are kept.') ?>">
                <i class="fas fa-trash-alt" aria-hidden="true"></i> <?= et('Delete LDAP configuration') ?>
            </button>
        </div>
        <span class="form-hint"><?= eth('Test and preview use the {saved} settings. Save first after making changes.', ['saved' => '<em>' . et('saved') . '</em>']) ?></span>
    </form>
</main>

<?= jsonDataBlock('ldapImportConfig', $pageConfig) ?>
<script src="<?= e(assetUrl('js/post-action.js')) ?>"></script>
<script src="<?= e(assetUrl('js/tag-picker.js')) ?>"></script>
<script src="<?= e(assetUrl('js/ldap-import.js')) ?>"></script>
</body>
</html>
