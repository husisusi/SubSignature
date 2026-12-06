<?php
/**
 * admin_gmail.php - Google Workspace (Gmail) connector (administrators only).
 *
 * Off by default. While it is off, SubSignature never contacts Google.
 * See includes/GmailService.php for the security rules and docs/GMAIL.md for
 * the setup in Google Cloud and the Google Admin console.
 */
require_once 'includes/config.php';
require_once 'includes/GmailService.php';
requireAdmin();

$admin_id = (int)$_SESSION['user_id'];

/** Report of the last run, kept in the session for one page view. */
function gmailStoreReport(array $result, string $title): void
{
    $items = [];
    foreach (array_slice($result['items'], 0, 500) as $it) {
        $items[] = [
            'email'    => $it['email'],
            'name'     => $it['name'],
            'action'   => $it['action'],
            'result'   => $it['result'],
            'message'  => $it['message'],
            'warnings' => $it['warnings'],
        ];
    }
    $_SESSION['gmail_report'] = ['title' => $title, 'counts' => $result['counts'], 'stopped' => $result['stopped'], 'items' => $items];
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    requireCsrf();
    $action = (string)($_POST['action'] ?? '');

    if ($action === 'save_settings') {
        $enable  = ($_POST['enabled'] ?? '') === '1';
        $domains = GmailService::parseDomains(cleanMultilineText($_POST['domains'] ?? '', 2000));
        $baseRaw = cleanText($_POST['image_base_url'] ?? '', 300);
        $base    = GmailService::normaliseBaseUrl($baseRaw);
        $problems = [];
        if ($baseRaw !== '' && $base === '') {
            $problems[] = t('The public address must be an https:// address without user name, query or fragment, e.g. https://signatures.example.com/.');
        }
        if ($enable && !GmailService::hasKey($db)) {
            $problems[] = t('Upload the service-account key first.');
            $enable = false;
        }
        if ($enable && !$domains) {
            $problems[] = t('Enter at least one Google Workspace domain.');
            $enable = false;
        }
        $wasEnabled = GmailService::enabled($db);
        setSetting($db, 'gmail_domains', implode("\n", $domains));
        if ($baseRaw === '' || $base !== '') {
            setSetting($db, 'gmail_image_base_url', $base);
        }
        setSetting($db, 'gmail_enabled', $enable ? '1' : '0');
        logSecurityEventToDB($db, 'GMAIL_SETTINGS_CHANGED', $admin_id,
            ($enable ? 'enabled' : 'disabled') . ', domains: ' . implode(' ', $domains) . ($wasEnabled !== $enable ? ' (switched ' . ($enable ? 'on' : 'off') . ')' : ''));
        if ($problems) {
            setFlash('error', implode(' ', $problems));
        } else {
            setFlash('success', t('Gmail settings saved.'));
        }
        header('Location: admin_gmail.php');
        exit;
    }

    if ($action === 'upload_key') {
        $up = $_FILES['sa_key'] ?? null;
        if (!is_array($up) || ($up['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK || !is_uploaded_file((string)$up['tmp_name'])) {
            setFlash('error', t('No file selected or upload failed.'));
        } elseif ((int)$up['size'] > GMAIL_KEY_MAX_BYTES) {
            setFlash('error', t('The key file is empty or too large.'));
        } else {
            $json = (string)file_get_contents((string)$up['tmp_name'], false, null, 0, GMAIL_KEY_MAX_BYTES + 1);
            [$account, $err] = GmailService::parseServiceAccount($json);
            if ($account === null) {
                setFlash('error', $err);
            } else {
                GmailService::storeKey($db, $account);
                logSecurityEventToDB($db, 'GMAIL_KEY_UPLOADED', $admin_id, $account['client_email'] . ($account['private_key_id'] !== '' ? ' (key ' . substr($account['private_key_id'], 0, 8) . '...)' : ''));
                setFlash('success', t('Service-account key stored (encrypted): {account}', ['account' => $account['client_email']]));
            }
        }
        // The temporary upload is removed by PHP at the end of the request.
        header('Location: admin_gmail.php');
        exit;
    }

    if ($action === 'delete_key') {
        GmailService::deleteKey($db);
        logSecurityEventToDB($db, 'GMAIL_KEY_DELETED', $admin_id, 'connector switched off');
        setFlash('success', t('The key was deleted and the Gmail connector switched off.'));
        header('Location: admin_gmail.php');
        exit;
    }

    if (in_array($action, ['test', 'sync', 'restore'], true)) {
        $lock = gmailAcquireLock();
        if ($lock === null) {
            setFlash('error', t('Another Gmail run is in progress. Please try again in a moment.'));
            header('Location: admin_gmail.php');
            exit;
        }
        @set_time_limit(300);
        $svc = new GmailService($db);
        try {
            if ($action === 'test') {
                $addr = cleanText($_POST['address'] ?? '', 254);
                $info = $svc->testAddress($addr);
                logSecurityEventToDB($db, 'GMAIL_TEST', $admin_id, $info['email']);
                setFlash('success', t('Connection works: Gmail signature of {email} read ({length} characters). Nothing was changed.', ['email' => $info['email'], 'length' => $info['length']]));
            } elseif ($action === 'sync') {
                $only = cleanText($_POST['only'] ?? '', 254);
                $limit = (int)($_POST['limit'] ?? GMAIL_WEB_RUN_LIMIT);
                $limit = ($limit < 1 || $limit > GMAIL_WEB_RUN_LIMIT) ? GMAIL_WEB_RUN_LIMIT : $limit;
                $result = $svc->run([
                    'apply'    => true,
                    'force'    => ($_POST['force'] ?? '') === '1',
                    'only'     => $only,
                    'limit'    => $limit,
                    'deadline' => time() + 240,
                ]);
                logSecurityEventToDB($db, 'GMAIL_SYNC_RUN', $admin_id, json_encode($result['counts']) . ($only !== '' ? ' only ' . $only : ''));
                gmailStoreReport($result, t('Synchronisation'));
                setFlash('success', t('Gmail synchronisation finished: {written} written, {unchanged} unchanged, {errors} errors.', $result['counts']));
            } else {
                $addr = cleanText($_POST['email'] ?? '', 254);
                $svc->restore($addr);
                logSecurityEventToDB($db, 'GMAIL_SIGNATURE_RESTORED', $admin_id, $addr);
                setFlash('success', t('The original Gmail signature of {email} was put back.', ['email' => $addr]));
            }
        } catch (GmailException $e) {
            setFlash('error', $e->getMessage());
        } catch (Throwable $e) {
            error_log('Gmail connector: ' . $e->getMessage());
            setFlash('error', t('An unexpected error occurred. Details are in the server log.'));
        } finally {
            gmailReleaseLock($lock);
        }
        header('Location: admin_gmail.php');
        exit;
    }

    if ($action === 'forget') {
        $addr = cleanText($_POST['email'] ?? '', 254);
        (new GmailService($db))->forget($addr);
        logSecurityEventToDB($db, 'GMAIL_MAILBOX_FORGOTTEN', $admin_id, $addr);
        setFlash('success', t('{email} is no longer managed. Its Gmail signature was not changed.', ['email' => $addr]));
        header('Location: admin_gmail.php');
        exit;
    }

    header('Location: admin_gmail.php');
    exit;
}

$message = popFlash('success');
$error = popFlash('error');
$report = $_SESSION['gmail_report'] ?? null;
unset($_SESSION['gmail_report']);

$svc = new GmailService($db);
$enabled = GmailService::enabled($db);
$hasKey = GmailService::hasKey($db);
$keyInfo = GmailService::keyInfo($db);
$domains = GmailService::domains($db);
$baseUrl = GmailService::imageBaseUrl($db);
$lastRunData = json_decode(getSetting($db, 'gmail_last_run', ''), true);
$lastRun = '';
if (is_array($lastRunData) && isset($lastRunData['counts']) && is_array($lastRunData['counts'])) {
    $lastRun = t('{time}: {written} written, {unchanged} unchanged, {errors} errors', [
        'time'      => (string)($lastRunData['time'] ?? ''),
        'written'   => (int)($lastRunData['counts']['written'] ?? 0),
        'unchanged' => (int)($lastRunData['counts']['unchanged'] ?? 0),
        'errors'    => (int)($lastRunData['counts']['errors'] ?? 0),
    ]);
}
$mailboxes = $svc->mailboxes();
$orphaned = array_flip($svc->orphanedMailboxes());

// Preview: computed locally, Google is not contacted.
$preview = null;
if (isset($_GET['preview'])) {
    $preview = $svc->plan();
}

// Suggestion for the public address: how the administrator reached this page.
$suggestBase = 'https://' . preg_replace('/[^A-Za-z0-9.\-:\[\]]/', '', (string)($_SERVER['HTTP_HOST'] ?? 'signatures.example.com'))
             . rtrim(str_replace('\\', '/', dirname((string)($_SERVER['SCRIPT_NAME'] ?? '/'))), '/') . '/';

$actionLabels = ['new' => t('New'), 'changed' => t('To update'), 'unchanged' => t('Unchanged'), 'error' => t('Error')];
$resultLabels = ['ok' => t('Written'), 'warn' => t('Written with warning'), 'error' => t('Error'), 'unchanged' => t('Unchanged'), 'pending' => t('Not done yet')];
?>
<!DOCTYPE html>
<html lang="<?= e(currentLang()) ?>" dir="<?= e(langDir()) ?>">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <?php echo csrfMeta(); ?>
    <title><?= et('Gmail (Google Workspace)') ?> - SubSignature</title>
    <?= i18nHead() ?>
    <script src="<?= assetUrl('js/theme.js') ?>"></script>
    <link rel="stylesheet" href="<?= assetUrl('css/theme.css') ?>">
    <link rel="stylesheet" href="<?= assetUrl('css/style.css') ?>">
    <link rel="stylesheet" href="<?= assetUrl('css/all.min.css') ?>">
    <style>
        .form-label { display: block; font-size: 0.85rem; font-weight: 600; color: var(--text-muted); margin-bottom: 0.4rem; }
        .form-input { width: 100%; padding: 0.6rem; border: 1px solid var(--border-strong); border-radius: 6px; font-size: 0.95rem; background: var(--bg-white); color: var(--text-main); }
        textarea.form-input { resize: vertical; font-family: monospace; font-size: 0.85rem; }
        .gm-body { padding: 1.25rem 1.5rem 1.5rem; }
        .gm-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 1rem 1.5rem; }
        .gm-hint { display: block; color: var(--text-muted); font-size: 0.78rem; margin-top: 0.3rem; }
        .gm-status { display: flex; flex-wrap: wrap; gap: 0.6rem 1.5rem; font-size: 0.9rem; }
        .gm-status span { display: inline-flex; align-items: center; gap: 0.4rem; }
        .tag { padding: 2px 8px; border-radius: 12px; font-size: 0.72rem; font-weight: 700; text-transform: uppercase; white-space: nowrap; }
        .tag-ok { background: var(--success-bg); color: var(--success-text); }
        .tag-off { background: var(--bg-subtle); color: var(--text-muted); border: 1px solid var(--border-strong); }
        .tag-err { background: var(--danger-bg); color: var(--danger-text); }
        .tag-warn { background: var(--warning-bg); color: var(--warning-text); }
        .gm-table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
        .gm-table th, .gm-table td { text-align: start; padding: 0.55rem 0.6rem; border-bottom: 1px solid var(--border); vertical-align: top; }
        .gm-table th { color: var(--text-muted); font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.03em; }
        .gm-msg { color: var(--text-muted); font-size: 0.8rem; margin-top: 0.15rem; }
        .gm-actions { display: flex; flex-wrap: wrap; gap: 0.75rem; align-items: end; }
        .gm-actions > div { min-width: 220px; flex: 1; }
        .gm-steps { margin: 0.5rem 0 0; padding-inline-start: 1.25rem; line-height: 1.6; font-size: 0.9rem; }
        details.gm-guide summary { cursor: pointer; font-weight: 600; color: var(--text-muted); }
        code { background: var(--bg-subtle); padding: 1px 6px; border-radius: 4px; word-break: break-all; }
        @media (max-width: 900px) { .gm-grid { grid-template-columns: 1fr; } }
    </style>
    <script src="<?= assetUrl('js/post-action.js') ?>" defer></script>
</head>
<body>

    <aside class="sidebar">
        <?php include 'includes/navbar.php'; ?>
        <div class="sidebar-footer">
        <?= langSwitcher() ?>
            <div class="user-profile">
                <div class="avatar"><?php echo e(strtoupper(substr((string)($_SESSION['username'] ?? ''), 0, 1))); ?></div>
                <div class="user-info">
                    <div><?php echo e($_SESSION['username']); ?></div>
                    <span><?= eRoleLabel() ?></span>
                </div>
            </div>
            <a href="logout.php" class="btn-logout"><i class="fas fa-sign-out-alt"></i> <span><?= et('Sign Out') ?></span></a>
        </div>
    </aside>

    <main class="main-content">
        <header class="page-header">
            <h2><i class="fab fa-google"></i> <?= et('Gmail (Google Workspace)') ?> <span class="tag tag-warn" style="vertical-align:middle;">Beta</span></h2>
            <p><?= et('Writes the SubSignature signatures into the Gmail settings of your Google Workspace users. Off by default - while it is off, SubSignature never contacts Google.') ?></p>
        </header>

        <?= flashAlerts($message, $error) ?>

        <section class="card" style="margin-bottom:1.5rem;">
            <div class="card-header"><h3><i class="fas fa-circle-info"></i> <?= et('Status') ?></h3></div>
            <div class="gm-body">
                <div class="gm-status">
                    <span><?= et('Connector') ?>: <?php if ($enabled): ?><span class="tag tag-ok"><?= et('On') ?></span><?php else: ?><span class="tag tag-off"><?= et('Off') ?></span><?php endif; ?></span>
                    <span><?= et('Service account') ?>: <?php if ($hasKey): ?><code><?php echo e($keyInfo['client_email']); ?></code><?php else: ?><span class="tag tag-off"><?= et('not uploaded') ?></span><?php endif; ?></span>
                    <span><?= et('Domains') ?>: <?php echo $domains ? e(implode(', ', $domains)) : '<span class="tag tag-off">' . et('none') . '</span>'; ?></span>
                    <span><?= et('Managed mailboxes') ?>: <?php echo count($mailboxes); ?></span>
                </div>
                <?php if ($lastRun !== ''): ?>
                <p class="gm-hint" style="margin-top:0.75rem;"><?= et('Last run') ?>: <?php echo e($lastRun); ?></p>
                <?php endif; ?>
                <?php if ($hasKey && $keyInfo['client_id'] !== ''): ?>
                <p class="gm-hint"><?= eth('Client ID for the domain-wide delegation: {id} - scope: {scope}', ['id' => '<code>' . e($keyInfo['client_id']) . '</code>', 'scope' => '<code>' . e(GMAIL_SCOPE) . '</code>']) ?></p>
                <?php endif; ?>
            </div>
        </section>

        <?php if ($report): ?>
        <section class="card" style="margin-bottom:1.5rem;" id="report">
            <div class="card-header"><h3><i class="fas fa-list-check"></i> <?php echo e($report['title']); ?></h3></div>
            <div class="gm-body">
                <?php if ($report['stopped'] === 'limit'): ?>
                <div class="alert alert-warning"><?= et('The limit for one run was reached. Start the synchronisation again for the remaining mailboxes (or use the command-line tool).') ?></div>
                <?php elseif ($report['stopped'] === 'time'): ?>
                <div class="alert alert-warning"><?= et('The time limit for one run was reached. Start the synchronisation again for the remaining mailboxes.') ?></div>
                <?php elseif ($report['stopped'] === 'connection'): ?>
                <div class="alert alert-error"><?= et('Stopped: Google could not be reached several times in a row.') ?></div>
                <?php endif; ?>
                <div style="overflow-x:auto;">
                <table class="gm-table">
                    <thead><tr><th><?= et('Email') ?></th><th><?= et('Name') ?></th><th><?= et('Result') ?></th></tr></thead>
                    <tbody>
                    <?php foreach ($report['items'] as $it):
                        $cls = ['ok' => 'tag-ok', 'warn' => 'tag-warn', 'error' => 'tag-err'][$it['result']] ?? 'tag-off'; ?>
                        <tr>
                            <td dir="ltr" style="text-align:start;"><?php echo e($it['email']); ?></td>
                            <td><?php echo e($it['name']); ?></td>
                            <td><span class="tag <?php echo $cls; ?>"><?php echo e($resultLabels[$it['result']] ?? $it['result']); ?></span>
                                <?php if ($it['message'] !== ''): ?><div class="gm-msg"><?php echo e($it['message']); ?></div><?php endif; ?>
                                <?php foreach ($it['warnings'] as $w): ?><div class="gm-msg"><?php echo e($w); ?></div><?php endforeach; ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                    <?php if (!$report['items']): ?><tr><td colspan="3" style="color:var(--text-muted);"><?= et('No signatures for the allowed domains.') ?></td></tr><?php endif; ?>
                    </tbody>
                </table>
                </div>
            </div>
        </section>
        <?php endif; ?>

        <section class="card" style="margin-bottom:1.5rem;">
            <div class="card-header"><h3><i class="fas fa-sliders-h"></i> <?= et('Settings') ?></h3></div>
            <form method="POST" action="admin_gmail.php" class="gm-body">
                <?php echo csrfField(); ?>
                <input type="hidden" name="action" value="save_settings">
                <label style="display:flex; align-items:center; gap:0.5rem; font-weight:600; margin-bottom:1rem;">
                    <input type="checkbox" name="enabled" value="1" <?php echo $enabled ? 'checked' : ''; ?>>
                    <?= et('Gmail connector switched on') ?>
                </label>
                <div class="gm-grid">
                    <div>
                        <label class="form-label" for="domains"><?= et('Allowed Google Workspace domains') ?></label>
                        <textarea name="domains" id="domains" class="form-input" rows="3" spellcheck="false" placeholder="example.com"><?php echo e(implode("\n", $domains)); ?></textarea>
                        <span class="gm-hint"><?= et('One domain per line. Only signatures with an address in these domains are written to Gmail.') ?></span>
                    </div>
                    <div>
                        <label class="form-label" for="image_base_url"><?= et('Public address of SubSignature (for pictures)') ?></label>
                        <input type="url" name="image_base_url" id="image_base_url" class="form-input" maxlength="300" placeholder="<?php echo e($suggestBase); ?>" value="<?php echo e($baseUrl); ?>">
                        <span class="gm-hint"><?= et('Gmail loads signature pictures from the internet. Pictures from Manage Images are linked with this https address; it must be reachable from the internet. Empty = such pictures are left out.') ?></span>
                    </div>
                </div>
                <div style="margin-top:1rem;"><button type="submit" class="btn btn-primary"><i class="fas fa-save"></i> <?= et('Save') ?></button></div>
            </form>
        </section>

        <section class="card" style="margin-bottom:1.5rem;">
            <div class="card-header"><h3><i class="fas fa-key"></i> <?= et('Service-account key') ?></h3></div>
            <div class="gm-body">
                <form method="POST" action="admin_gmail.php" enctype="multipart/form-data" class="gm-actions">
                    <?php echo csrfField(); ?>
                    <input type="hidden" name="action" value="upload_key">
                    <div>
                        <label class="form-label" for="sa_key"><?= et('Key file (JSON) of the service account') ?></label>
                        <input type="file" name="sa_key" id="sa_key" accept=".json,application/json" class="form-input" required>
                    </div>
                    <button type="submit" class="btn btn-primary"><i class="fas fa-upload"></i> <?= et('Upload key') ?></button>
                    <?php if ($hasKey): ?>
                    <button type="button" class="btn btn-danger" data-post="admin_gmail.php" data-params='{"action":"delete_key"}' data-confirm="<?= et('Delete the stored key? The Gmail connector is switched off.') ?>"><i class="fas fa-trash"></i> <?= et('Delete key') ?></button>
                    <?php endif; ?>
                </form>
                <span class="gm-hint"><?= et('The key is checked, stored encrypted and never shown again. Only the client e-mail address, the client ID and the private key are used; all other entries of the file are ignored.') ?></span>

                <details class="gm-guide" style="margin-top:1rem;">
                    <summary><?= et('Setup in Google (step by step)') ?></summary>
                    <ol class="gm-steps">
                        <li><?= et('Google Cloud console: create (or choose) a project and enable the "Gmail API".') ?></li>
                        <li><?= et('Create a service account in that project and a key of type JSON for it. Keep the file safe - it is a password.') ?></li>
                        <li><?= eth('Google Admin console: Security - Access and data control - API controls - Domain-wide delegation - Add new: the client ID of the service account and only the scope {scope}.', ['scope' => '<code>' . e(GMAIL_SCOPE) . '</code>']) ?></li>
                        <li><?= et('Here: upload the key, enter your domain(s) and the public address, switch the connector on and save.') ?></li>
                        <li><?= et('Check the preview, test with your own address, then synchronise. For regular runs use the command-line tool with cron.') ?></li>
                    </ol>
                    <p class="gm-hint"><?= eth('Command line (on the server, e.g. hourly with cron): {cmd}', ['cmd' => '<code>php tools/gmail_sync.php --apply</code>']) ?></p>
                </details>
            </div>
        </section>

        <section class="card" style="margin-bottom:1.5rem;">
            <div class="card-header"><h3><i class="fas fa-rotate"></i> <?= et('Synchronise') ?></h3></div>
            <div class="gm-body">
                <div class="gm-actions" style="margin-bottom:1.25rem;">
                    <a href="admin_gmail.php?preview=1#preview" class="btn btn-secondary"><i class="fas fa-eye"></i> <?= et('Preview (Google is not contacted)') ?></a>
                </div>
                <form method="POST" action="admin_gmail.php" class="gm-actions" style="margin-bottom:1.25rem;">
                    <?php echo csrfField(); ?>
                    <input type="hidden" name="action" value="test">
                    <div>
                        <label class="form-label" for="test_address"><?= et('Test with one address (read only)') ?></label>
                        <input type="email" name="address" id="test_address" class="form-input" maxlength="254" required placeholder="you@example.com">
                    </div>
                    <button type="submit" class="btn btn-secondary" <?php echo $enabled ? '' : 'disabled'; ?>><i class="fas fa-plug-circle-check"></i> <?= et('Test connection') ?></button>
                </form>
                <form method="POST" action="admin_gmail.php" class="gm-actions" onsubmit="return confirm(<?= e(tj('Write the signatures to Gmail now?')) ?>);">
                    <?php echo csrfField(); ?>
                    <input type="hidden" name="action" value="sync">
                    <div>
                        <label class="form-label" for="only"><?= et('Only this address (optional)') ?></label>
                        <input type="email" name="only" id="only" class="form-input" maxlength="254" placeholder="you@example.com">
                    </div>
                    <div style="max-width:160px; min-width:120px;">
                        <label class="form-label" for="limit"><?= et('At most') ?></label>
                        <input type="number" name="limit" id="limit" class="form-input" min="1" max="<?= (int)GMAIL_WEB_RUN_LIMIT ?>" value="<?= (int)GMAIL_WEB_RUN_LIMIT ?>">
                    </div>
                    <label style="display:flex; align-items:center; gap:0.4rem; font-size:0.9rem; min-width:auto; flex:0 0 auto;">
                        <input type="checkbox" name="force" value="1"> <?= et('Also rewrite unchanged ones') ?>
                    </label>
                    <button type="submit" class="btn btn-primary" <?php echo $enabled ? '' : 'disabled'; ?>><i class="fas fa-cloud-arrow-up"></i> <?= et('Synchronise now') ?></button>
                </form>
                <?php if (!$enabled): ?><span class="gm-hint"><?= et('Switch the connector on to test or synchronise.') ?></span><?php endif; ?>
                <span class="gm-hint"><?= et('Only active signatures of active users are written - per address the newest one. Before the first change, the signature found in Gmail is saved and can be put back. Inactive or deleted signatures are left as they are in Gmail.') ?></span>
            </div>
        </section>

        <?php if ($preview !== null): ?>
        <section class="card" style="margin-bottom:1.5rem;" id="preview">
            <div class="card-header"><h3><i class="fas fa-eye"></i> <?= et('Preview') ?></h3></div>
            <div class="gm-body" style="overflow-x:auto;">
                <table class="gm-table">
                    <thead><tr><th><?= et('Email') ?></th><th><?= et('Name') ?></th><th><?= et('Next run') ?></th></tr></thead>
                    <tbody>
                    <?php foreach ($preview as $it):
                        $cls = ['new' => 'tag-ok', 'changed' => 'tag-warn', 'error' => 'tag-err'][$it['action']] ?? 'tag-off'; ?>
                        <tr>
                            <td dir="ltr" style="text-align:start;"><?php echo e($it['email']); ?></td>
                            <td><?php echo e($it['name']); ?></td>
                            <td><span class="tag <?php echo $cls; ?>"><?php echo e($actionLabels[$it['action']] ?? $it['action']); ?></span>
                                <?php if ($it['message'] !== ''): ?><div class="gm-msg"><?php echo e($it['message']); ?></div><?php endif; ?>
                                <?php foreach ($it['warnings'] as $w): ?><div class="gm-msg"><?php echo e($w); ?></div><?php endforeach; ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                    <?php if (!$preview): ?><tr><td colspan="3" style="color:var(--text-muted);"><?= et('No signatures for the allowed domains.') ?></td></tr><?php endif; ?>
                    </tbody>
                </table>
            </div>
        </section>
        <?php endif; ?>

        <section class="card">
            <div class="card-header"><h3><i class="fas fa-inbox"></i> <?= et('Managed mailboxes') ?></h3></div>
            <div class="gm-body" style="overflow-x:auto;">
                <table class="gm-table">
                    <thead><tr><th><?= et('Email') ?></th><th><?= et('Status') ?></th><th><?= et('Last change') ?></th><th><?= et('Original saved') ?></th><th></th></tr></thead>
                    <tbody>
                    <?php foreach ($mailboxes as $email => $box):
                        $st = (string)$box['last_status'];
                        $cls = ['ok' => 'tag-ok', 'warn' => 'tag-warn', 'error' => 'tag-err'][$st] ?? 'tag-off'; ?>
                        <tr>
                            <td dir="ltr" style="text-align:start;"><?php echo e($email); ?>
                                <?php if (isset($orphaned[$email])): ?><div class="gm-msg"><i class="fas fa-circle-pause"></i> <?= et('Signature inactive or deleted in SubSignature - the Gmail signature is left as it is.') ?></div><?php endif; ?>
                            </td>
                            <td><span class="tag <?php echo $cls; ?>"><?php echo e($st !== '' ? ($resultLabels[$st] ?? $st) : '-'); ?></span>
                                <?php if ((string)$box['last_message'] !== ''): ?><div class="gm-msg"><?php echo e($box['last_message']); ?></div><?php endif; ?></td>
                            <td style="white-space:nowrap;"><?php echo e((string)($box['synced_at'] ?? '')); ?></td>
                            <td style="white-space:nowrap;"><?php echo $box['backup_saved_at'] !== null ? e((string)$box['backup_saved_at']) : '-'; ?></td>
                            <td style="white-space:nowrap;">
                                <?php if ($box['backup_saved_at'] !== null && $enabled): ?>
                                <button type="button" class="btn btn-sm btn-secondary" data-post="admin_gmail.php" data-params='<?php echo e(json_encode(['action' => 'restore', 'email' => $email])); ?>'
                                        data-confirm="<?= et('Put the original Gmail signature back for this address? SubSignature stops managing it until the next synchronisation.') ?>"><i class="fas fa-rotate-left"></i> <?= et('Restore original') ?></button>
                                <?php endif; ?>
                                <button type="button" class="btn btn-sm btn-secondary" data-post="admin_gmail.php" data-params='<?php echo e(json_encode(['action' => 'forget', 'email' => $email])); ?>'
                                        data-confirm="<?= et('Forget this mailbox? Its Gmail signature and the saved original are not changed in Gmail, but the saved original is deleted here.') ?>"><i class="fas fa-eraser"></i> <?= et('Forget') ?></button>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                    <?php if (!$mailboxes): ?><tr><td colspan="5" style="color:var(--text-muted);"><?= et('No mailbox has been changed yet.') ?></td></tr><?php endif; ?>
                    </tbody>
                </table>
            </div>
        </section>
    </main>
</body>
</html>
