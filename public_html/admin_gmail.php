<?php
/**
 * admin_gmail.php - Google Workspace (Gmail) connector (administrators only).
 *
 * Off by default. While it is off, SubSignature never contacts Google: the
 * service refuses every request to Google itself (GmailService::assertReady),
 * the buttons here are only a convenience. The preview is computed locally.
 * See includes/GmailService.php for the security rules and docs/GMAIL.md for
 * the setup in Google Cloud and the Google Admin console.
 *
 * Every action is POST + CSRF and is answered with a redirect. The page
 * contains no inline script (CSP_STRICT_SCRIPTS).
 */
define('CSP_STRICT_SCRIPTS', true);
require_once 'includes/config.php';
require_once 'includes/uploads.php';
require_once 'includes/GmailService.php';
requireAdmin();

$admin_id = (int)$_SESSION['user_id'];

/** Stores a message and returns to the page. */
function gmailRedirect(string $type = '', string $text = ''): void
{
    if ($type !== '' && $text !== '') {
        setFlash($type, $text);
    }
    header('Location: admin_gmail.php');
    exit;
}

/** Report of the last run, kept in the session for one page view. */
function gmailStoreReport(array $result): void
{
    $items = [];
    foreach (array_slice($result['items'], 0, 500) as $it) {
        $items[] = [
            'email'    => $it['email'],
            'name'     => $it['name'],
            'result'   => $it['result'],
            'message'  => $it['message'],
            'warnings' => $it['warnings'],
        ];
    }
    $_SESSION['gmail_report'] = ['counts' => $result['counts'], 'stopped' => $result['stopped'], 'items' => $items];
}

// ---------------------------------------------------------------------
// ACTIONS
// ---------------------------------------------------------------------
if (postBodyTooLarge()) {
    gmailRedirect('error', t('The upload is larger than this server accepts ({size}).', ['size' => formatBytes(iniSizeBytes('post_max_size'))]));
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
            gmailRedirect('error', implode(' ', $problems));
        }
        gmailRedirect('success', t('Gmail settings saved.'));
    }

    if ($action === 'upload_key') {
        $file = uploadedSingleFile('sa_key');
        if ($file === null) {
            gmailRedirect('error', t('No file selected or upload failed.'));
        }
        $problem = uploadErrorText($file, GMAIL_KEY_MAX_BYTES);
        if ($problem !== '') {
            gmailRedirect('error', $problem);
        }
        $json = (string)file_get_contents($file['tmp'], false, null, 0, GMAIL_KEY_MAX_BYTES + 1);
        [$account, $err] = GmailService::parseServiceAccount($json);
        if ($account === null) {
            gmailRedirect('error', $err);
        }
        GmailService::storeKey($db, $account);
        logSecurityEventToDB($db, 'GMAIL_KEY_UPLOADED', $admin_id, $account['client_email'] . ($account['private_key_id'] !== '' ? ' (key ' . substr($account['private_key_id'], 0, 8) . '...)' : ''));
        // The temporary upload is removed by PHP at the end of the request.
        gmailRedirect('success', t('Service-account key stored (encrypted): {account}', ['account' => $account['client_email']]));
    }

    if ($action === 'delete_key') {
        GmailService::deleteKey($db);
        logSecurityEventToDB($db, 'GMAIL_KEY_DELETED', $admin_id, 'connector switched off');
        gmailRedirect('success', t('The key was deleted and the Gmail connector switched off.'));
    }

    if (in_array($action, ['test', 'sync', 'restore'], true)) {
        // These are the only actions that may contact Google - one at a time.
        $lock = gmailAcquireLock();
        if ($lock === null) {
            gmailRedirect('error', t('Another Gmail run is in progress. Please try again in a moment.'));
        }
        @set_time_limit(300);
        $svc = new GmailService($db);
        $type = 'success';
        try {
            if ($action === 'test') {
                $info = $svc->testAddress(cleanText($_POST['address'] ?? '', 254));
                logSecurityEventToDB($db, 'GMAIL_TEST', $admin_id, $info['email']);
                $text = t('Connection works: Gmail signature of {email} read ({length} characters). Nothing was changed.', ['email' => $info['email'], 'length' => $info['length']]);
            } elseif ($action === 'sync') {
                $only = cleanText($_POST['only'] ?? '', 254);
                $limit = (int)($_POST['limit'] ?? GMAIL_WEB_RUN_LIMIT);
                $result = $svc->run([
                    'apply'    => true,
                    'force'    => ($_POST['force'] ?? '') === '1',
                    'only'     => $only,
                    'limit'    => ($limit < 1 || $limit > GMAIL_WEB_RUN_LIMIT) ? GMAIL_WEB_RUN_LIMIT : $limit,
                    'deadline' => time() + 240,
                ]);
                logSecurityEventToDB($db, 'GMAIL_SYNC_RUN', $admin_id, json_encode($result['counts']) . ($only !== '' ? ' only ' . $only : ''));
                gmailStoreReport($result);
                $text = t('Gmail synchronisation finished: {written} written, {unchanged} unchanged, {errors} errors.', $result['counts']);
            } else {
                $addr = cleanText($_POST['email'] ?? '', 254);
                $svc->restore($addr);
                logSecurityEventToDB($db, 'GMAIL_SIGNATURE_RESTORED', $admin_id, $addr);
                $text = t('The original Gmail signature of {email} was put back.', ['email' => $addr]);
            }
        } catch (GmailException $e) {
            $type = 'error';
            $text = $e->getMessage();
        } catch (Throwable $e) {
            error_log('Gmail connector: ' . $e->getMessage());
            $type = 'error';
            $text = t('An unexpected error occurred. Details are in the server log.');
        } finally {
            gmailReleaseLock($lock);
        }
        gmailRedirect($type, $text);
    }

    if ($action === 'forget') {
        $addr = cleanText($_POST['email'] ?? '', 254);
        if (!(new GmailService($db))->forget($addr)) {
            gmailRedirect('error', t('{email} is not managed by SubSignature.', ['email' => $addr]));
        }
        logSecurityEventToDB($db, 'GMAIL_MAILBOX_FORGOTTEN', $admin_id, $addr);
        gmailRedirect('success', t('{email} is no longer managed. Its Gmail signature was not changed.', ['email' => $addr]));
    }

    gmailRedirect();
}

// ---------------------------------------------------------------------
// PAGE (computed locally - nothing here contacts Google)
// ---------------------------------------------------------------------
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
$mailboxes = $svc->mailboxes();
$orphaned = array_flip($svc->orphanedMailboxes());
$preview = isset($_GET['preview']) ? $svc->plan() : null;

$lastRun = '';
$lastRunData = json_decode(getSetting($db, 'gmail_last_run', ''), true);
if (is_array($lastRunData) && isset($lastRunData['counts']) && is_array($lastRunData['counts'])) {
    $lastRun = t('{time}: {written} written, {unchanged} unchanged, {errors} errors', [
        'time'      => (string)($lastRunData['time'] ?? ''),
        'written'   => (int)($lastRunData['counts']['written'] ?? 0),
        'unchanged' => (int)($lastRunData['counts']['unchanged'] ?? 0),
        'errors'    => (int)($lastRunData['counts']['errors'] ?? 0),
    ]);
}

// Suggestion for the public address: how the administrator reached this page.
$suggestBase = 'https://' . preg_replace('/[^A-Za-z0-9.\-:\[\]]/', '', (string)($_SERVER['HTTP_HOST'] ?? 'signatures.example.com'))
             . rtrim(str_replace('\\', '/', dirname((string)($_SERVER['SCRIPT_NAME'] ?? '/'))), '/') . '/';

// Labels and colours of the states (state--ok, --warn, --error, --off in css/distribution.css).
$actionLabels = ['new' => t('New'), 'changed' => t('To update'), 'unchanged' => t('Unchanged'), 'error' => t('Error')];
$resultLabels = ['ok' => t('Written'), 'warn' => t('Written with warning'), 'error' => t('Error'), 'unchanged' => t('Unchanged'), 'pending' => t('Not done yet')];
$stateClass = ['ok' => 'ok', 'new' => 'ok', 'warn' => 'warn', 'changed' => 'warn', 'error' => 'error'];

/** One state pill: the label is escaped, the class comes from the fixed list above. */
function gmailState(string $key, array $labels, array $classes): string
{
    $label = $key === '' ? '-' : ($labels[$key] ?? $key);
    return '<span class="state state--' . ($classes[$key] ?? 'off') . '">' . e($label) . '</span>';
}

/** Rows of the preview and the report: address, name, state with its notes. */
function gmailItemRows(array $items, string $field, array $labels, array $classes): string
{
    $html = '';
    foreach ($items as $it) {
        $notes = '';
        foreach (array_merge([(string)$it['message']], $it['warnings']) as $note) {
            if ($note !== '') {
                $notes .= '<span class="cell-sub">' . e($note) . '</span>';
            }
        }
        $html .= '<tr><td dir="ltr" class="cell-address">' . e($it['email']) . '</td><td>' . e($it['name']) . '</td>'
               . '<td class="cell-state">' . gmailState((string)$it[$field], $labels, $classes) . $notes . '</td></tr>';
    }
    if ($html === '') {
        $html = '<tr><td colspan="3" class="cell-empty">' . et('No signatures for the allowed domains.') . '</td></tr>';
    }
    return $html;
}

$offAttr = $enabled ? '' : ' disabled';
$busyText = et('Please wait...');
?>
<!DOCTYPE html>
<html lang="<?= e(currentLang()) ?>" dir="<?= e(langDir()) ?>">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title><?= et('Gmail (Google Workspace)') ?> - SubSignature</title>
<?= i18nHead() ?>
<script src="<?= e(assetUrl('js/theme.js')) ?>"></script>
<link rel="stylesheet" href="<?= e(assetUrl('css/theme.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/style.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/all.min.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/distribution.css')) ?>">
<?= csrfMeta() ?>
</head>
<body>

<?php include __DIR__ . '/includes/sidebar.php'; ?>

<main class="main-content">
    <header class="page-header">
        <h2><i class="fab fa-google" aria-hidden="true"></i> <?= et('Gmail (Google Workspace)') ?> <span class="state state--warn state--title">Beta</span></h2>
        <p><?= et('Writes the SubSignature signatures into the Gmail settings of your Google Workspace users. Off by default - while it is off, SubSignature never contacts Google.') ?></p>
    </header>

    <?= flashAlerts($message, $error) ?>

    <!-- Status -->
    <section class="card card--spaced">
        <div class="card-header"><h3><i class="fas fa-circle-info" aria-hidden="true"></i> <?= et('Status') ?></h3></div>
        <div class="status-list">
            <span class="status-item"><?= et('Connector') ?>: <?= $enabled ? '<span class="state state--ok">' . et('On') . '</span>' : '<span class="state state--off">' . et('Off') . '</span>' ?></span>
            <span class="status-item"><?= et('Service account') ?>: <?= $hasKey ? '<code dir="ltr">' . e($keyInfo['client_email']) . '</code>' : '<span class="state state--off">' . et('not uploaded') . '</span>' ?></span>
            <span class="status-item"><?= et('Domains') ?>: <?= $domains ? '<span dir="ltr">' . e(implode(', ', $domains)) . '</span>' : '<span class="state state--off">' . et('none') . '</span>' ?></span>
            <span class="status-item"><?= et('Managed mailboxes') ?>: <?= count($mailboxes) ?></span>
        </div>
        <?php if ($lastRun !== ''): ?>
        <p class="form-hint form-hint--block"><?= et('Last run') ?>: <?= e($lastRun) ?></p>
        <?php endif; ?>
        <?php if ($hasKey && $keyInfo['client_id'] !== ''): ?>
        <p class="form-hint"><?= eth('Client ID for the domain-wide delegation: {id} - scope: {scope}', ['id' => '<code dir="ltr">' . e($keyInfo['client_id']) . '</code>', 'scope' => '<code dir="ltr">' . e(GMAIL_SCOPE) . '</code>']) ?></p>
        <?php endif; ?>
    </section>

    <?php if (is_array($report) && isset($report['items'], $report['counts'])): ?>
    <!-- Report of the last run (one page view) -->
    <section class="card card--spaced" id="report">
        <div class="card-header"><h3><i class="fas fa-list-check" aria-hidden="true"></i> <?= et('Synchronisation') ?></h3></div>
        <?php if ($report['stopped'] === 'limit'): ?>
        <?= alertBox('warning', t('The limit for one run was reached. Start the synchronisation again for the remaining mailboxes (or use the command-line tool).')) ?>
        <?php elseif ($report['stopped'] === 'time'): ?>
        <?= alertBox('warning', t('The time limit for one run was reached. Start the synchronisation again for the remaining mailboxes.')) ?>
        <?php elseif ($report['stopped'] === 'connection'): ?>
        <?= alertBox('error', t('Stopped: Google could not be reached several times in a row.')) ?>
        <?php endif; ?>
        <div class="table-scroll">
            <table class="dist-table">
                <thead><tr><th><?= et('Email') ?></th><th><?= et('Name') ?></th><th><?= et('Result') ?></th></tr></thead>
                <tbody><?= gmailItemRows($report['items'], 'result', $resultLabels, $stateClass) ?></tbody>
            </table>
        </div>
    </section>
    <?php endif; ?>

    <!-- Service-account key -->
    <section class="card card--spaced">
        <div class="card-header"><h3 id="gmail-key" class="settings-anchor"><i class="fas fa-key" aria-hidden="true"></i> <?= et('Service-account key') ?></h3></div>
        <form method="POST" action="admin_gmail.php" enctype="multipart/form-data" class="dist-actions">
            <?= csrfField() ?>
            <input type="hidden" name="action" value="upload_key">
            <div class="dist-actions-field">
                <label class="form-label" for="sa_key"><?= et('Key file (JSON) of the service account') ?></label>
                <input type="file" name="sa_key" id="sa_key" accept=".json,application/json" class="form-input" required>
            </div>
            <button type="submit" class="btn btn-primary"><i class="fas fa-upload" aria-hidden="true"></i> <?= et('Upload key') ?></button>
            <?php if ($hasKey): ?>
            <button type="button" class="btn btn-danger" data-post="admin_gmail.php" data-params="<?= e(json_encode(['action' => 'delete_key'])) ?>"
                    data-confirm="<?= et('Delete the stored key? The Gmail connector is switched off.') ?>"><i class="fas fa-trash" aria-hidden="true"></i> <?= et('Delete key') ?></button>
            <?php endif; ?>
        </form>
        <p class="form-hint"><?= et('The key is checked, stored encrypted and never shown again. Only the client e-mail address, the client ID and the private key are used; all other entries of the file are ignored.') ?></p>

        <details class="dist-guide">
            <summary><?= et('Setup in Google (step by step)') ?></summary>
            <ol class="dist-steps">
                <li><?= et('Google Cloud console: create (or choose) a project and enable the "Gmail API".') ?></li>
                <li><?= et('Create a service account in that project and a key of type JSON for it. Keep the file safe - it is a password.') ?></li>
                <li><?= eth('Google Admin console: Security - Access and data control - API controls - Domain-wide delegation - Add new: the client ID of the service account and only the scope {scope}.', ['scope' => '<code dir="ltr">' . e(GMAIL_SCOPE) . '</code>']) ?></li>
                <li><?= et('Here: upload the key, enter your domain(s) and the public address, switch the connector on and save.') ?></li>
                <li><?= et('Check the preview, test with your own address, then synchronise. For regular runs use the command-line tool with cron.') ?></li>
            </ol>
            <p class="form-hint"><?= eth('Command line (on the server, e.g. hourly with cron): {cmd}', ['cmd' => '<code dir="ltr">php tools/gmail_sync.php --apply</code>']) ?></p>
        </details>
    </section>

    <!-- Settings -->
    <section class="card card--spaced">
        <div class="card-header"><h3 id="gmail-settings" class="settings-anchor"><i class="fas fa-sliders-h" aria-hidden="true"></i> <?= et('Settings') ?></h3></div>
        <form method="POST" action="admin_gmail.php" data-unsaved-warning>
            <?= csrfField() ?>
            <input type="hidden" name="action" value="save_settings">
            <label class="check-label check-label--strong">
                <input type="checkbox" name="enabled" value="1"<?= $enabled ? ' checked' : '' ?>>
                <?= et('Gmail connector switched on') ?>
            </label>
            <div class="dist-grid">
                <div>
                    <label class="form-label" for="domains"><?= et('Allowed Google Workspace domains') ?></label>
                    <textarea name="domains" id="domains" class="form-input form-input--code" rows="3" spellcheck="false" dir="ltr" placeholder="example.com"><?= e(implode("\n", $domains)) ?></textarea>
                    <span class="form-hint"><?= et('One domain per line. Only signatures with an address in these domains are written to Gmail.') ?></span>
                </div>
                <div>
                    <label class="form-label" for="image_base_url"><?= et('Public address of SubSignature (for pictures)') ?></label>
                    <input type="url" name="image_base_url" id="image_base_url" class="form-input" maxlength="300" dir="ltr" placeholder="<?= e($suggestBase) ?>" value="<?= e($baseUrl) ?>">
                    <span class="form-hint"><?= et('Gmail loads signature pictures from the internet. Pictures from Manage Images are linked with this https address; it must be reachable from the internet. Empty = such pictures are left out.') ?></span>
                </div>
            </div>
            <div class="dist-submit"><button type="submit" class="btn btn-primary"><i class="fas fa-save" aria-hidden="true"></i> <?= et('Save') ?></button></div>
        </form>
    </section>

    <!-- Synchronise -->
    <section class="card card--spaced">
        <div class="card-header"><h3><i class="fas fa-rotate" aria-hidden="true"></i> <?= et('Synchronise') ?></h3></div>
        <div class="dist-actions dist-actions--block">
            <a href="admin_gmail.php?preview=1#preview" class="btn btn-secondary"><i class="fas fa-eye" aria-hidden="true"></i> <?= et('Preview (Google is not contacted)') ?></a>
        </div>
        <form method="POST" action="admin_gmail.php" class="dist-actions dist-actions--block" data-busy="<?= $busyText ?>">
            <?= csrfField() ?>
            <input type="hidden" name="action" value="test">
            <div class="dist-actions-field">
                <label class="form-label" for="test_address"><?= et('Test with one address (read only)') ?></label>
                <input type="email" name="address" id="test_address" class="form-input" maxlength="254" required dir="ltr" placeholder="you@example.com">
            </div>
            <button type="submit" class="btn btn-secondary"<?= $offAttr ?>><i class="fas fa-plug-circle-check" aria-hidden="true"></i> <span class="btn-label"><?= et('Test connection') ?></span></button>
        </form>
        <form method="POST" action="admin_gmail.php" class="dist-actions" data-busy="<?= $busyText ?>">
            <?= csrfField() ?>
            <input type="hidden" name="action" value="sync">
            <div class="dist-actions-field">
                <label class="form-label" for="only"><?= et('Only this address (optional)') ?></label>
                <input type="email" name="only" id="only" class="form-input" maxlength="254" dir="ltr" placeholder="you@example.com">
            </div>
            <div class="dist-actions-field dist-actions-field--narrow">
                <label class="form-label" for="limit"><?= et('At most') ?></label>
                <input type="number" name="limit" id="limit" class="form-input" min="1" max="<?= (int)GMAIL_WEB_RUN_LIMIT ?>" value="<?= (int)GMAIL_WEB_RUN_LIMIT ?>">
            </div>
            <label class="check-label">
                <input type="checkbox" name="force" value="1"> <?= et('Also rewrite unchanged ones') ?>
            </label>
            <button type="submit" class="btn btn-primary" data-confirm="<?= et('Write the signatures to Gmail now?') ?>"<?= $offAttr ?>><i class="fas fa-cloud-arrow-up" aria-hidden="true"></i> <span class="btn-label"><?= et('Synchronise now') ?></span></button>
        </form>
        <?php if (!$enabled): ?><p class="form-hint"><?= et('Switch the connector on to test or synchronise.') ?></p><?php endif; ?>
        <p class="form-hint"><?= et('Only active signatures of active users are written - per address the newest one. Before the first change, the signature found in Gmail is saved and can be put back. Inactive or deleted signatures are left as they are in Gmail.') ?></p>
    </section>

    <?php if ($preview !== null): ?>
    <!-- Preview (local) -->
    <section class="card card--spaced" id="preview">
        <div class="card-header"><h3><i class="fas fa-eye" aria-hidden="true"></i> <?= et('Preview') ?></h3></div>
        <div class="table-scroll">
            <table class="dist-table">
                <thead><tr><th><?= et('Email') ?></th><th><?= et('Name') ?></th><th><?= et('Next run') ?></th></tr></thead>
                <tbody><?= gmailItemRows($preview, 'action', $actionLabels, $stateClass) ?></tbody>
            </table>
        </div>
    </section>
    <?php endif; ?>

    <!-- Managed mailboxes -->
    <section class="card">
        <div class="card-header"><h3><i class="fas fa-inbox" aria-hidden="true"></i> <?= et('Managed mailboxes') ?></h3></div>
        <div class="table-scroll">
            <table class="dist-table">
                <thead><tr><th><?= et('Email') ?></th><th><?= et('Status') ?></th><th><?= et('Last change') ?></th><th><?= et('Original saved') ?></th><th class="col-actions"></th></tr></thead>
                <tbody>
                <?php foreach ($mailboxes as $email => $box): $email = (string)$email; ?>
                    <tr>
                        <td class="cell-address"><span dir="ltr"><?= e($email) ?></span>
                            <?php if (isset($orphaned[$email])): ?><span class="cell-sub"><i class="fas fa-circle-pause" aria-hidden="true"></i> <?= et('Signature inactive or deleted in SubSignature - the Gmail signature is left as it is.') ?></span><?php endif; ?>
                        </td>
                        <td><?= gmailState((string)$box['last_status'], $resultLabels, $stateClass) ?>
                            <?php if ((string)$box['last_message'] !== ''): ?><span class="cell-sub"><?= e((string)$box['last_message']) ?></span><?php endif; ?></td>
                        <td class="cell-date"><?= e((string)($box['synced_at'] ?? '')) ?></td>
                        <td class="cell-date"><?= $box['backup_saved_at'] !== null ? e((string)$box['backup_saved_at']) : '-' ?></td>
                        <td class="col-actions">
                            <div class="row-actions">
                            <?php if ($box['backup_saved_at'] !== null && $enabled): ?>
                                <button type="button" class="btn btn-sm btn-secondary" data-post="admin_gmail.php" data-params="<?= e(json_encode(['action' => 'restore', 'email' => $email])) ?>"
                                        data-confirm="<?= et('Put the original Gmail signature back for this address? SubSignature stops managing it until the next synchronisation.') ?>"><i class="fas fa-rotate-left" aria-hidden="true"></i> <?= et('Restore original') ?></button>
                            <?php endif; ?>
                                <button type="button" class="btn btn-sm btn-secondary" data-post="admin_gmail.php" data-params="<?= e(json_encode(['action' => 'forget', 'email' => $email])) ?>"
                                        data-confirm="<?= et('Forget this mailbox? Its Gmail signature and the saved original are not changed in Gmail, but the saved original is deleted here.') ?>"><i class="fas fa-eraser" aria-hidden="true"></i> <?= et('Forget') ?></button>
                            </div>
                        </td>
                    </tr>
                <?php endforeach; ?>
                <?php if (!$mailboxes): ?><tr><td colspan="5" class="cell-empty"><?= et('No mailbox has been changed yet.') ?></td></tr><?php endif; ?>
                </tbody>
            </table>
        </div>
    </section>
</main>

<script src="<?= e(assetUrl('js/post-action.js')) ?>"></script>
<script src="<?= e(assetUrl('js/gmail.js')) ?>"></script>
</body>
</html>
