<?php
/**
 * admin_logs.php - system logs (administrators only): security events, mail
 * log, login attempts and API requests, with the numbers of the last 24 hours.
 *
 * Read only. The open list is part of the address (?tab=...), so it works
 * without JavaScript and stays open after filtering or reloading; js/logs.js
 * switches lists without reloading. Logged values are always escaped - they
 * can contain anything a visitor or client sent. The page contains no inline
 * script (CSP_STRICT_SCRIPTS).
 */
define('CSP_STRICT_SCRIPTS', true);
require_once 'includes/config.php';
require_once 'includes/system_admin.php';
requireAdmin();

$limit = (int)($_GET['limit'] ?? LOG_ROW_DEFAULT);
$limit = in_array($limit, LOG_ROW_LIMITS, true) ? $limit : LOG_ROW_DEFAULT;
$apiErrorsOnly = ($_GET['api_errors'] ?? '') === '1';
$tab = in_array($_GET['tab'] ?? '', LOG_TABS, true) ? (string)$_GET['tab'] : 'security';

$stats = systemLogStats($db);
$lists = systemLogLists($db, $limit, $apiErrorsOnly);
$apiLogMode = apiLogMode($db);
$apiLogDays = apiLogRetentionDays($db);

/** Address of this page with the current choices and the given changes. */
function logsUrl(array $change): string
{
    global $limit, $apiErrorsOnly, $tab;
    $params = array_merge(['tab' => $tab, 'limit' => $limit, 'api_errors' => $apiErrorsOnly ? '1' : ''], $change);
    return 'admin_logs.php?' . http_build_query(array_filter($params, 'strlen'));
}

$tabs = [
    'security' => ['icon' => 'fa-shield-alt', 'label' => t('Security Events')],
    'email'    => ['icon' => 'fa-envelope', 'label' => t('Email Logs')],
    'login'    => ['icon' => 'fa-key', 'label' => t('Login Attempts')],
    'api'      => ['icon' => 'fa-plug', 'label' => t('API Requests')],
];
$levelIcons = ['danger' => 'times-circle', 'warning' => 'exclamation-triangle', 'success' => 'check-circle', 'info' => 'info-circle'];
$tiles = [
    ['label' => t('Emails Sent (24h)'), 'value' => $stats['mails_sent'], 'icon' => 'fa-paper-plane', 'tone' => 'success'],
    ['label' => t('Security Alerts (24h)'), 'value' => $stats['security_alerts'], 'icon' => 'fa-shield-alt', 'tone' => $stats['security_alerts'] > 0 ? 'danger' : 'info'],
    ['label' => t('Login Failures (24h)'), 'value' => $stats['failed_logins'], 'icon' => 'fa-user-lock', 'tone' => $stats['failed_logins'] > 0 ? 'warning' : 'info'],
    ['label' => t('API Requests (24h)'), 'value' => $stats['api_requests'], 'icon' => 'fa-plug', 'tone' => $stats['api_errors'] > 0 ? 'warning' : 'info',
     'sub' => $stats['api_errors'] > 0 ? t('Errors: {count}', ['count' => $stats['api_errors']]) : ''],
];
$dash = '<span class="cell-faint">-</span>';
?>
<!DOCTYPE html>
<html lang="<?= e(currentLang()) ?>" dir="<?= e(langDir()) ?>">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title><?= et('System Audit') ?> - SubSignature</title>
<?= i18nHead() ?>
<script src="<?= e(assetUrl('js/theme.js')) ?>"></script>
<link rel="stylesheet" href="<?= e(assetUrl('css/theme.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/style.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/all.min.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/system.css')) ?>">
</head>
<body>

<?php include __DIR__ . '/includes/sidebar.php'; ?>

<main class="main-content">
    <header class="page-header page-header--actions">
        <div>
            <h2><?= et('System Audit') ?></h2>
            <p><?= et('Overview of system health and logs.') ?></p>
        </div>
        <form method="GET" action="admin_logs.php" class="limit-selector">
            <i class="fas fa-list" aria-hidden="true"></i>
            <label for="logLimit"><?= et('Show:') ?></label>
            <input type="hidden" name="tab" value="<?= e($tab) ?>" data-log-tab-field>
            <?php if ($apiErrorsOnly): ?><input type="hidden" name="api_errors" value="1"><?php endif; ?>
            <select name="limit" id="logLimit" data-autosubmit>
                <?php foreach (LOG_ROW_LIMITS as $value): ?>
                <option value="<?= $value ?>"<?= $limit === $value ? ' selected' : '' ?>><?= $value ?></option>
                <?php endforeach; ?>
            </select>
            <noscript><button type="submit" class="btn btn-sm btn-secondary"><?= et('Show') ?></button></noscript>
        </form>
    </header>

    <div class="stat-tiles">
        <?php foreach ($tiles as $t): ?>
        <div class="stat-card stat-card--<?= e($t['tone']) ?>">
            <div class="stat-body">
                <span class="stat-label"><?= e($t['label']) ?></span>
                <span class="stat-value"><?= (int)$t['value'] ?><?php if (!empty($t['sub'])): ?> <span class="stat-sub"><?= e($t['sub']) ?></span><?php endif; ?></span>
            </div>
            <i class="fas <?= e($t['icon']) ?> stat-icon stat-icon--boxed" aria-hidden="true"></i>
        </div>
        <?php endforeach; ?>
    </div>

    <nav class="tabs" role="tablist" aria-label="<?= et('System Audit') ?>">
        <?php foreach ($tabs as $id => $info): ?>
        <a href="<?= e(logsUrl(['tab' => $id])) ?>" class="tab-btn<?= $tab === $id ? ' active' : '' ?>" role="tab" id="tabbtn-<?= $id ?>"
           aria-controls="tab-<?= $id ?>" aria-selected="<?= $tab === $id ? 'true' : 'false' ?>" tabindex="<?= $tab === $id ? '0' : '-1' ?>"
           data-log-tab="<?= $id ?>"><i class="fas <?= $info['icon'] ?>" aria-hidden="true"></i> <?= e($info['label']) ?></a>
        <?php endforeach; ?>
    </nav>

    <!-- Security events -->
    <div id="tab-security" class="tab-content" role="tabpanel" aria-labelledby="tabbtn-security"<?= $tab === 'security' ? '' : ' hidden' ?>>
        <section class="card card--flush">
            <div class="table-scroll">
                <table class="sys-table log-table">
                    <thead><tr><th class="col-time"><?= et('Time') ?></th><th><?= et('Type') ?></th><th><?= et('User') ?></th><th><?= et('Details') ?></th><th><?= et('IP Address') ?></th></tr></thead>
                    <tbody>
                    <?php foreach ($lists['security'] as $row): $level = securityEventLevel((string)$row['event_type']); ?>
                        <tr>
                            <td class="cell-date cell-muted"><?= e(storedTime($row['created_at'])) ?></td>
                            <td><span class="badge badge-<?= $level ?>"><i class="fas fa-<?= $levelIcons[$level] ?>" aria-hidden="true"></i> <?= e($row['event_type']) ?></span></td>
                            <td><?= $row['real_username'] ? '<strong>' . e($row['real_username']) . '</strong>' : $dash ?></td>
                            <td class="cell-wrap"><?= e((string)$row['details']) ?></td>
                            <td><span class="ip-addr" dir="ltr"><?= e((string)$row['ip_address']) ?></span></td>
                        </tr>
                    <?php endforeach; ?>
                    <?php if (!$lists['security']): ?><tr><td colspan="5" class="cell-empty"><?= et('No logs available.') ?></td></tr><?php endif; ?>
                    </tbody>
                </table>
            </div>
        </section>
    </div>

    <!-- Mail log -->
    <div id="tab-email" class="tab-content" role="tabpanel" aria-labelledby="tabbtn-email"<?= $tab === 'email' ? '' : ' hidden' ?>>
        <section class="card card--flush">
            <div class="table-scroll">
                <table class="sys-table log-table">
                    <thead><tr><th class="col-time"><?= et('Time') ?></th><th><?= et('Status') ?></th><th><?= et('Recipient') ?></th><th><?= et('Result Message') ?></th></tr></thead>
                    <tbody>
                    <?php foreach ($lists['email'] as $row): $ok = $row['status'] === 'success'; ?>
                        <tr>
                            <td class="cell-date cell-muted"><?= e(storedTime($row['created_at'])) ?></td>
                            <td><?php if ($ok): ?><span class="badge badge-success"><i class="fas fa-check" aria-hidden="true"></i> <?= et('Sent') ?></span>
                                <?php else: ?><span class="badge badge-danger"><i class="fas fa-exclamation-triangle" aria-hidden="true"></i> <?= et('Error') ?></span><?php endif; ?></td>
                            <td><strong><?= e((string)$row['recipient']) ?></strong></td>
                            <td class="cell-wrap<?= $ok ? '' : ' cell-error' ?>"><?= e((string)$row['message']) ?></td>
                        </tr>
                    <?php endforeach; ?>
                    <?php if (!$lists['email']): ?><tr><td colspan="4" class="cell-empty"><?= et('No logs available.') ?></td></tr><?php endif; ?>
                    </tbody>
                </table>
            </div>
        </section>
    </div>

    <!-- Login attempts -->
    <div id="tab-login" class="tab-content" role="tabpanel" aria-labelledby="tabbtn-login"<?= $tab === 'login' ? '' : ' hidden' ?>>
        <section class="card card--flush">
            <div class="table-scroll">
                <table class="sys-table log-table">
                    <thead><tr><th class="col-time"><?= et('Time') ?></th><th><?= et('Status') ?></th><th><?= et('User Attempt') ?></th><th><?= et('IP Address') ?></th><th><?= et('User Agent') ?></th></tr></thead>
                    <tbody>
                    <?php foreach ($lists['login'] as $row): ?>
                        <tr>
                            <td class="cell-date cell-muted"><?= e(storedTime($row['attempted_at'])) ?></td>
                            <td><?php if ($row['successful']): ?><span class="badge badge-success"><i class="fas fa-check" aria-hidden="true"></i> <?= et('Success') ?></span>
                                <?php else: ?><span class="badge badge-danger"><i class="fas fa-times" aria-hidden="true"></i> <?= et('Failed') ?></span><?php endif; ?></td>
                            <td><?= e((string)$row['username']) ?></td>
                            <td><span class="ip-addr" dir="ltr"><?= e((string)$row['ip_address']) ?></span></td>
                            <td class="cell-agent" title="<?= e((string)$row['user_agent']) ?>"><?= e((string)$row['user_agent']) ?></td>
                        </tr>
                    <?php endforeach; ?>
                    <?php if (!$lists['login']): ?><tr><td colspan="5" class="cell-empty"><?= et('No logs available.') ?></td></tr><?php endif; ?>
                    </tbody>
                </table>
            </div>
        </section>
    </div>

    <!-- API requests -->
    <div id="tab-api" class="tab-content" role="tabpanel" aria-labelledby="tabbtn-api"<?= $tab === 'api' ? '' : ' hidden' ?>>
        <section class="card card--flush">
            <div class="api-log-toolbar">
                <span class="api-log-mode">
                    <i class="fas fa-info-circle" aria-hidden="true"></i>
                    <?php if ($apiLogMode === 'off'): ?><?= et('API logging is switched off.') ?>
                    <?php elseif ($apiLogMode === 'errors'): ?><?= et('Only failed requests are logged, kept for {days} days.', ['days' => $apiLogDays]) ?>
                    <?php else: ?><?= et('All requests are logged, kept for {days} days.', ['days' => $apiLogDays]) ?><?php endif; ?>
                    <a href="admin_config.php#cfg-general"><?= et('Change') ?></a>
                </span>
                <form method="GET" action="admin_logs.php" class="api-log-filter">
                    <input type="hidden" name="tab" value="api">
                    <input type="hidden" name="limit" value="<?= $limit ?>">
                    <label class="check-line"><input type="checkbox" name="api_errors" value="1"<?= $apiErrorsOnly ? ' checked' : '' ?> data-autosubmit> <?= et('Only errors') ?></label>
                    <noscript><button type="submit" class="btn btn-sm btn-secondary"><?= et('Show') ?></button></noscript>
                </form>
            </div>

            <h4 class="api-log-heading"><i class="fas fa-desktop" aria-hidden="true"></i> <?= et('Clients in the last 24 hours') ?></h4>
            <div class="table-scroll">
                <table class="sys-table log-table">
                    <thead><tr><th><?= et('Client') ?></th><th><?= et('Token') ?></th><th><?= et('IP Address') ?></th><th class="col-time"><?= et('Last seen') ?></th><th><?= et('Requests') ?></th><th><?= et('Errors') ?></th></tr></thead>
                    <tbody>
                    <?php foreach ($lists['clients'] as $row): ?>
                        <tr>
                            <td><strong><?= e((string)$row['who']) ?></strong></td>
                            <td><?= (string)$row['token_label'] !== '' ? e((string)$row['token_label']) : $dash ?></td>
                            <td><span class="ip-addr" dir="ltr"><?= e((string)$row['ip_address']) ?></span></td>
                            <td class="cell-date cell-muted"><?= e(storedTime($row['last_seen'])) ?></td>
                            <td><?= (int)$row['requests'] ?></td>
                            <td><?= (int)$row['errors'] > 0 ? '<span class="badge badge-danger">' . (int)$row['errors'] . '</span>' : '<span class="cell-muted">0</span>' ?></td>
                        </tr>
                    <?php endforeach; ?>
                    <?php if (!$lists['clients']): ?><tr><td colspan="6" class="cell-empty"><?= et('No API requests in the last 24 hours.') ?></td></tr><?php endif; ?>
                    </tbody>
                </table>
            </div>

            <h4 class="api-log-heading"><i class="fas fa-list" aria-hidden="true"></i> <?= et('Requests') ?></h4>
            <div class="table-scroll">
                <table class="sys-table log-table">
                    <thead><tr><th class="col-time"><?= et('Time') ?></th><th><?= et('Result') ?></th><th><?= et('Request') ?></th><th><?= et('Token') ?></th><th><?= et('Client') ?></th><th><?= et('IP Address') ?></th></tr></thead>
                    <tbody>
                    <?php foreach ($lists['api'] as $row):
                        $code = (int)$row['http_status'];
                        [$cls, $icon] = $code < 400 ? ['badge-success', 'check'] : ($code === 429 ? ['badge-warning', 'hourglass-half'] : ['badge-danger', 'times']); ?>
                        <tr>
                            <td class="cell-date cell-muted"><?= e(storedTime($row['created_at'], 'Y-m-d H:i:s')) ?></td>
                            <td><span class="badge <?= $cls ?>" title="<?= e((string)$row['result']) ?>"><i class="fas fa-<?= $icon ?>" aria-hidden="true"></i> <?= $code ?> <?= e(apiResultLabel((string)$row['result'])) ?></span></td>
                            <td>
                                <span class="api-endpoint" dir="ltr"><?= e($row['method'] . ' ' . $row['endpoint']) ?></span>
                                <?php if ($row['items'] !== null): ?><span class="api-meta"><?= et('Items: {count}', ['count' => (int)$row['items']]) ?></span><?php endif; ?>
                                <span class="api-meta"><?= (int)$row['duration_ms'] ?> ms</span>
                            </td>
                            <td><?= (string)$row['token_label'] !== '' ? e((string)$row['token_label']) : $dash ?></td>
                            <td class="col-client">
                                <?php if ((string)$row['device_id'] !== ''): ?><strong><?= e((string)$row['device_id']) ?></strong><?php endif; ?>
                                <span class="api-meta"><?= e((string)$row['client']) ?></span>
                            </td>
                            <td><span class="ip-addr" dir="ltr"><?= e((string)$row['ip_address']) ?></span></td>
                        </tr>
                    <?php endforeach; ?>
                    <?php if (!$lists['api']): ?><tr><td colspan="6" class="cell-empty"><?= et('No logs available.') ?></td></tr><?php endif; ?>
                    </tbody>
                </table>
            </div>
        </section>
    </div>
</main>

<script src="<?= e(assetUrl('js/logs.js')) ?>"></script>
</body>
</html>
