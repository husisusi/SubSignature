<?php
/**
 * admin_api.php - API tokens for the signature API (api/v1/), used by the
 * SubSignature desktop agent (Outlook / Thunderbird).
 *
 * Administrators and technicians only; every action is POST + CSRF and is
 * answered with a redirect. Only the SHA-256 hash of a token is stored
 * (includes/api_tokens.php); the clear text is shown exactly once, right after
 * it was created. The page contains no inline script (CSP_STRICT_SCRIPTS).
 */
define('CSP_STRICT_SCRIPTS', true);
require_once 'includes/config.php';
require_once 'includes/api_tokens.php';
requireStaff();

$admin_id = (int)$_SESSION['user_id'];

// ---------------------------------------------------------------------
// ACTIONS
// ---------------------------------------------------------------------
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    requireCsrf();
    $action = (string)($_POST['action'] ?? '');

    if ($action === 'create') {
        $label = cleanText($_POST['label'] ?? '', API_TOKEN_LABEL_MAX);
        $days = (int)($_POST['expires_days'] ?? -1);
        $scopes = apiTokenScopes($_POST['scope'] ?? null);
        $problem = apiTokenInputError($label, $days, $scopes);
        if ($problem !== '') {
            setFlash('error', $problem);
        } else {
            $token = apiTokenCreate($db, $label, $days, $scopes, $admin_id);
            logSecurityEventToDB($db, 'API_TOKEN_CREATED', $admin_id, 'Label: ' . $label . ', scope: ' . implode(',', $scopes));
            setFlash('success', t('Token created. Copy it now, it will not be shown again.'));
            // Kept in the session for exactly one page view (popFlash below).
            setFlash('new_token', $token);
        }
    } elseif ($action === 'revoke' || $action === 'delete') {
        $id = (int)($_POST['token_id'] ?? 0);
        if ($id > 0 && apiTokenRemove($db, $id, $action === 'delete')) {
            logSecurityEventToDB($db, $action === 'revoke' ? 'API_TOKEN_REVOKED' : 'API_TOKEN_DELETED', $admin_id, 'Token ID: ' . $id);
            setFlash('success', $action === 'revoke' ? t('Token revoked.') : t('Token deleted.'));
        }
    }
    header('Location: admin_api.php');
    exit;
}

// ---------------------------------------------------------------------
// PAGE
// ---------------------------------------------------------------------
$message = popFlash('success');
$error = popFlash('error');
$new_token = popFlash('new_token');
$tokens = apiTokenList($db);
$scopeLabels = apiScopeLabels();
$stateLabels = ['active' => t('active'), 'expired' => t('expired'), 'revoked' => t('revoked')];
$pageConfig = ['i18n' => [
    'copied'     => t('Token copied.'),
    'copyFailed' => t('The token could not be copied. Please select it and copy it by hand.'),
]];
?>
<!DOCTYPE html>
<html lang="<?= e(currentLang()) ?>" dir="<?= e(langDir()) ?>">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title><?= et('API Tokens') ?> - SubSignature</title>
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
        <h2><?= et('API Tokens') ?></h2>
        <p><?= et('Access for the SubSignature desktop agent (Outlook / Thunderbird): reading signatures and/or reporting sync status.') ?></p>
    </header>

    <?= flashAlerts($message, $error) ?>

    <?php if ($new_token !== ''): ?>
    <section class="card card--spaced new-token" aria-labelledby="new-token-title">
        <h3 id="new-token-title" class="new-token-title"><i class="fas fa-key" aria-hidden="true"></i> <?= et('Your new token') ?></h3>
        <p class="form-hint"><?= et('Store it in the agent\'s configuration now. Only a hash is kept on the server.') ?></p>
        <div class="token-box">
            <code id="newToken" class="token-value" dir="ltr"><?= e($new_token) ?></code>
            <button type="button" class="btn btn-secondary btn-sm" id="copyToken" hidden>
                <i class="fas fa-copy" aria-hidden="true"></i> <span class="btn-label"><?= et('Copy token') ?></span>
            </button>
        </div>
        <p id="copyStatus" class="copy-status" role="status" aria-live="polite"></p>
    </section>
    <?php endif; ?>

    <section class="card card--spaced">
        <div class="card-header"><h3 id="api-create" class="settings-anchor"><i class="fas fa-plus-circle" aria-hidden="true"></i> <?= et('Create token') ?></h3></div>
        <form method="POST" action="admin_api.php" data-unsaved-warning>
            <?= csrfField() ?>
            <input type="hidden" name="action" value="create">
            <div class="token-create">
                <div class="token-create-label">
                    <label class="form-label" for="label"><?= et('Label') ?></label>
                    <input type="text" id="label" name="label" class="form-input" maxlength="<?= (int)API_TOKEN_LABEL_MAX ?>" required placeholder="<?= et('e.g. Windows rollout') ?>">
                </div>
                <div>
                    <label class="form-label" for="expires_days"><?= et('Expires') ?></label>
                    <select id="expires_days" name="expires_days" class="form-input">
                        <?php foreach (apiTokenExpiryLabels() as $days => $text): ?>
                        <option value="<?= (int)$days ?>"<?= $days === API_TOKEN_DEFAULT_DAYS ? ' selected' : '' ?>><?= e($text) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <button type="submit" class="btn btn-primary"><i class="fas fa-key" aria-hidden="true"></i> <?= et('Generate') ?></button>
            </div>
            <fieldset class="scope-row">
                <legend class="form-label"><?= et('Permissions') ?>:</legend>
                <?php foreach ($scopeLabels as $value => $text): ?>
                <label class="check-label">
                    <input type="checkbox" name="scope[]" value="<?= e($value) ?>"<?= $value === 'signatures:read' ? ' checked' : '' ?>>
                    <?= e($text) ?>
                </label>
                <?php endforeach; ?>
            </fieldset>
        </form>
        <p class="dist-note">
            <?= eth('API base URL: {url}.', ['url' => '<code dir="ltr">' . e(apiBaseUrl()) . '</code>']) ?>
            <?= eth('Send the token as {header}. The API is only served over HTTPS.', ['header' => '<code dir="ltr">Authorization: Bearer &lt;token&gt;</code>']) ?>
            <?= et('"Read signatures" lets the agent fetch signature content. "Report sync status" lets it report back whether it applied a signature - it can never change a signature\'s content with this permission. The recommended setup is one token per rollout group with both permissions.') ?>
            <?= eth('See {file}.', ['file' => '<code>docs/API.md</code>']) ?>
        </p>
    </section>

    <section class="card">
        <div class="card-header"><h3><i class="fas fa-list" aria-hidden="true"></i> <?= et('Tokens') ?></h3></div>
        <div class="table-scroll">
            <table class="dist-table">
                <thead>
                    <tr>
                        <th><?= et('Label') ?></th><th><?= et('Token') ?></th><th><?= et('Scope') ?></th><th><?= et('Created') ?></th>
                        <th><?= et('Expires') ?></th><th><?= et('Last used') ?></th><th><?= et('Status') ?></th><th class="col-actions"></th>
                    </tr>
                </thead>
                <tbody>
                <?php if (!$tokens): ?>
                    <tr><td colspan="8" class="cell-empty"><?= et('No tokens yet.') ?></td></tr>
                <?php endif; ?>
                <?php foreach ($tokens as $tok): $revoked = $tok['state'] === 'revoked'; ?>
                    <tr>
                        <td><?= e($tok['label']) ?></td>
                        <td><code dir="ltr"><?= e($tok['token_prefix']) ?>…</code></td>
                        <td><?php foreach ($tok['scopes'] as $s): ?><span class="scope-badge"><?= e($scopeLabels[$s] ?? $s) ?></span><?php endforeach; ?></td>
                        <td class="cell-date" title="<?= e(apiTokenTime($tok['created_at'])) ?> UTC"><?= e(substr((string)$tok['created_at'], 0, 10)) ?></td>
                        <td class="cell-date"<?= $tok['expires_at'] ? ' title="' . e(apiTokenTime($tok['expires_at'])) . ' UTC"' : '' ?>><?= $tok['expires_at'] ? e(substr((string)$tok['expires_at'], 0, 10)) : et('never') ?></td>
                        <td class="cell-date"<?= $tok['last_used_at'] ? ' title="' . e(apiTokenTime($tok['last_used_at'])) . ' UTC"' : '' ?>><?php if ($tok['last_used_at']): ?><?= e(apiTokenTime($tok['last_used_at'])) ?><span class="cell-sub" dir="ltr"><?= e((string)$tok['last_used_ip']) ?></span><?php else: ?>–<?php endif; ?></td>
                        <td><span class="state state--<?= e($tok['state']) ?>"><?= e($stateLabels[$tok['state']]) ?></span></td>
                        <td class="col-actions">
                            <div class="row-actions">
                            <?php if (!$revoked): ?>
                                <button type="button" class="btn btn-secondary btn-sm" data-post="admin_api.php"
                                        data-params="<?= e(json_encode(['action' => 'revoke', 'token_id' => (int)$tok['id']])) ?>"
                                        data-confirm="<?= et('Revoke this token? Agents using it lose access immediately.') ?>"><?= et('Revoke') ?></button>
                            <?php endif; ?>
                                <button type="button" class="btn btn-secondary btn-sm" data-post="admin_api.php"
                                        data-params="<?= e(json_encode(['action' => 'delete', 'token_id' => (int)$tok['id']])) ?>"
                                        data-confirm="<?= $revoked ? et('Delete this token entry?') : et('Delete this token? Agents using it lose access immediately.') ?>"><?= et('Delete') ?></button>
                            </div>
                        </td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </section>
</main>

<?= jsonDataBlock('apiTokensConfig', $pageConfig) ?>
<script src="<?= e(assetUrl('js/post-action.js')) ?>"></script>
<script src="<?= e(assetUrl('js/api-tokens.js')) ?>"></script>
</body>
</html>
