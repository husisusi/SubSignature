<?php
/**
 * admin_config.php - system configuration (administrators only): accounts,
 * language, agent status, API log, image hosts, company details, required
 * fields, SMTP, the scheduled LDAP import and the system status.
 *
 * Every value is checked on the server; a wrong value is reported and the
 * other settings are still saved. The SMTP password is stored encrypted, is
 * never sent back to the browser and can be removed. Every action is
 * POST + CSRF and is answered with a redirect. The page contains no inline
 * script (CSP_STRICT_SCRIPTS).
 */
define('CSP_STRICT_SCRIPTS', true);
require_once 'includes/config.php';
require_once 'includes/ldap_schedule.php';
requireAdmin();

$admin_id = (int)$_SESSION['user_id'];

/** A checkbox / switch of the form as '0' or '1'. */
function configFlag(string $name): string
{
    return ($_POST[$name] ?? '') === '1' ? '1' : '0';
}

/** A whole number within [min, max]; null when it is outside. */
function configNumber(string $name, int $min, int $max): ?int
{
    $value = filter_var($_POST[$name] ?? '', FILTER_VALIDATE_INT);
    return ($value === false || $value < $min || $value > $max) ? null : $value;
}

// ---------------------------------------------------------------------
// ACTION: test mail
// ---------------------------------------------------------------------
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'test_email') {
    requireCsrf();
    require_once 'includes/MailHelper.php';

    $recipient = cleanText($_POST['test_recipient'] ?? '', 254);
    if (!filter_var($recipient, FILTER_VALIDATE_EMAIL)) {
        setFlash('error', t('Invalid email address.'));
    } else {
        // The SMTP conversation is only collected when asked for. The mailer
        // hides the login itself; the masks below are a second line of defence.
        $result = MailHelper::send($recipient, t('SMTP test - SubSignature'),
            '<h3>' . et('SMTP test successful') . '</h3><p>' . et('Your configuration works.') . '</p>',
            t('SMTP test successful') . "\n" . t('Your configuration works.'), ($_POST['show_debug_log'] ?? '') === '1');
        $log = (string)$result['debug_log'];
        $log = (string)preg_replace('/(PASS\s+)\S+/', '$1*****', $log);
        $log = (string)preg_replace('/(auth\s+(?:login|plain)\s+)\S+/i', '$1[HIDDEN]', $log);
        if ($log !== '') {
            setFlash('debug', '--- SMTP TEST ' . gmdate('Y-m-d H:i:s') . " UTC ---\n" . $log);
        }
        if ($result['success']) {
            logSecurityEventToDB($db, 'SMTP_TEST', $admin_id, 'Sent to ' . $recipient);
            setFlash('success', t('Test email sent to {email}', ['email' => $recipient]));
        } else {
            setFlash('error', t('Test failed. See debug log.'));
        }
    }
    header('Location: admin_config.php');
    exit;
}

// ---------------------------------------------------------------------
// ACTIONS: scheduled LDAP import (save settings, run now, dry run)
// ---------------------------------------------------------------------
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'ldap_schedule_save') {
    requireCsrf();
    $ldapCfg = LdapConfig::load($db);
    [$sched, $problems] = LdapSchedule::fromInput($db, $_POST, $ldapCfg);
    // Saving on this page (administrators only) also approves the LDAP settings as they are now.
    LdapSchedule::save($db, $sched, $ldapCfg);
    logSecurityEventToDB($db, 'LDAP_SCHEDULE_SAVED', $admin_id, sprintf('enabled=%d interval=%dh target=%s create_new=%d deactivate=%d brake=%d%%',
        $sched['enabled'], $sched['interval'], $sched['target'], $sched['create_new'], $sched['deactivate'], $sched['brake']));
    if ($problems) {
        setFlash('error', implode(' ', $problems) . ' ' . t('Other settings were saved.'));
    } else {
        setFlash('success', t('Scheduled LDAP import saved.'));
    }
    header('Location: admin_config.php#cfg-ldap-schedule');
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'ldap_schedule_run') {
    requireCsrf();
    $mode = (string)($_POST['mode'] ?? '');
    if (!in_array($mode, ['dry', 'run', 'force'], true)) {
        $mode = 'dry';
    }
    // The safety brake can only be overridden for a run that it actually stopped
    // (the button is only shown then; the server checks it too).
    if ($mode === 'force' && LdapSchedule::lastRun($db)['status'] !== LdapSchedule::STATUS_BLOCKED) {
        $mode = 'run';
    }
    if (!checkRateLimit('ldap_run', 20, 600, 'uid:' . $admin_id)) {
        setFlash('error', t('Too many LDAP requests. Please wait a few minutes.'));
    } else {
        // A web run may take a while with a large directory.
        @set_time_limit(300);
        $run = LdapSchedule::execute($db, 'web', ['dry_run' => $mode === 'dry', 'ignore_brake' => $mode === 'force'], $admin_id);
        $text = LdapSchedule::describe($run);
        if ($run['status'] === LdapSchedule::STATUS_DRY_RUN) {
            // A preview that the safety brake would stop is shown as a warning.
            setFlash($run['code'] === 'brake' ? 'error' : 'success', t('Preview - nothing was written:') . ' ' . $text);
        } elseif ($run['status'] === LdapSchedule::STATUS_OK) {
            setFlash('success', t('LDAP import finished.') . ' ' . $text);
        } else {
            setFlash('error', $text);
        }
    }
    header('Location: admin_config.php#cfg-ldap-schedule');
    exit;
}

// ---------------------------------------------------------------------
// ACTION: save
// ---------------------------------------------------------------------
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['save_config'])) {
    requireCsrf();
    $problems = [];

    // Accounts and language
    setSetting($db, 'default_user_active', configFlag('default_user_active'));
    setSetting($db, 'allow_registration', configFlag('allow_registration'));
    $language = (string)($_POST['default_language'] ?? 'en');
    setSetting($db, 'default_language', isSupportedLanguage($language) ? $language : 'en');

    // Agent status: how long "ok" stays green, when silent devices are forgotten.
    // A value outside its range is reported and the stored value is kept.
    $numbers = [
        'status_freshness_hours'       => [1, 168, t('The sync freshness window must be between 1 and 168 hours.')],
        'status_device_retention_days' => [1, 365, t('The device retention must be between 1 and 365 days.')],
        'api_log_retention_days'       => [1, 365, t('The API log retention must be between 1 and 365 days.')],
    ];
    foreach ($numbers as $name => [$min, $max, $message]) {
        $value = configNumber($name, $min, $max);
        if ($value === null) {
            $problems[] = $message;
        } else {
            setSetting($db, $name, (string)$value);
        }
    }
    $mode = (string)($_POST['api_log_mode'] ?? 'all');
    setSetting($db, 'api_log_mode', in_array($mode, ['all', 'errors', 'off'], true) ? $mode : 'all');

    // Hosts whose images may be embedded by the API and shown in previews:
    // plain host names only, anything else is reported.
    $hostsRaw = cleanMultilineText($_POST['image_embed_hosts'] ?? '', 3000);
    $hosts = parseImageEmbedHosts($hostsRaw);
    $entered = array_filter(preg_split('/[\s,;]+/', strtolower($hostsRaw)) ?: [], 'strlen');
    $dropped = array_diff(array_unique($entered), $hosts);
    if ($dropped) {
        $problems[] = t('Ignored image hosts (enter host names only, e.g. www.example.com): {hosts}', ['hosts' => implode(', ', array_slice($dropped, 0, 10))]) . '.';
    }
    setSetting($db, 'image_embed_hosts', implode("\n", $hosts));

    // Company-wide values of {{COMPANY}}, {{WEBSITE}}, {{ADDRESS}}, {{DISCLAIMER}}
    $website = cleanText($_POST['company_website'] ?? '', 200);
    if ($website !== '' && !preg_match('#^https?://[^\s<>"\']+$#i', $website)) {
        $problems[] = t('The website must start with http:// or https://.');
        $website = '';
    }
    setSetting($db, 'company_company', cleanText($_POST['company_company'] ?? '', 100));
    setSetting($db, 'company_website', $website);
    setSetting($db, 'company_address', cleanMultilineText($_POST['company_address'] ?? '', 300));
    setSetting($db, 'company_disclaimer', cleanMultilineText($_POST['company_disclaimer'] ?? '', 1000));
    setSetting($db, 'custom_field_label', cleanText($_POST['custom_field_label'] ?? '', 40));
    setSetting($db, 'required_role', configFlag('required_role'));
    setSetting($db, 'required_phone', configFlag('required_phone'));
    // Email addresses in signatures (2.1.1)
    $ownBefore = addressOwnOnly($db);
    $policyBefore = addressDuplicatePolicy($db);
    setSetting($db, 'signature_own_address_only', configFlag('signature_own_address_only'));
    $policy = (string)($_POST['signature_duplicate_policy'] ?? '');
    setSetting($db, 'signature_duplicate_policy', $policy === ADDRESS_POLICY_WARN ? ADDRESS_POLICY_WARN : ADDRESS_POLICY_DEACTIVATE);
    if ($ownBefore !== addressOwnOnly($db) || $policyBefore !== addressDuplicatePolicy($db)) {
        logSecurityEventToDB($db, 'ADDRESS_RULES_CHANGED', $admin_id, sprintf('own_address_only=%d duplicates=%s',
            addressOwnOnly($db) ? 1 : 0, addressDuplicatePolicy($db)));
    }

    // SMTP - like the numbers above, a wrong value keeps the stored one.
    $host = cleanText($_POST['smtp_host'] ?? '', 255);
    if ($host !== '' && !preg_match('/^[A-Za-z0-9.\-]+$|^\[[0-9A-Fa-f:.]+\]$/', $host)) {
        $problems[] = t('Invalid SMTP host name.');
    } else {
        setSetting($db, 'smtp_host', $host);
    }
    $port = configNumber('smtp_port', 1, 65535);
    if ($port === null) {
        $problems[] = t('SMTP port must be between 1 and 65535.');
    } else {
        setSetting($db, 'smtp_port', (string)$port);
    }
    $secure = (string)($_POST['smtp_secure'] ?? 'tls');
    $fromEmail = cleanText($_POST['smtp_from_email'] ?? '', 254);
    if ($fromEmail !== '' && !filter_var($fromEmail, FILTER_VALIDATE_EMAIL)) {
        $problems[] = t('Invalid sender email address.');
    } else {
        setSetting($db, 'smtp_from_email', $fromEmail);
    }
    setSetting($db, 'smtp_auth', configFlag('smtp_auth'));
    setSetting($db, 'smtp_user', cleanText($_POST['smtp_user'] ?? '', 255));
    setSetting($db, 'smtp_secure', in_array($secure, ['tls', 'ssl', 'none'], true) ? $secure : 'tls');
    setSetting($db, 'smtp_from_name', cleanText($_POST['smtp_from_name'] ?? '', 100));
    // The password changes only when a new one is typed (stored encrypted) or
    // when "remove" is ticked; an empty field keeps it.
    $newPass = is_string($_POST['smtp_pass'] ?? null) ? $_POST['smtp_pass'] : '';
    $passNote = '';
    if ($newPass !== '') {
        setSetting($db, 'smtp_pass', encryptSecret($newPass));
        $passNote = '; SMTP password replaced';
    } elseif (configFlag('smtp_pass_remove') === '1') {
        setSetting($db, 'smtp_pass', '');
        $passNote = '; SMTP password removed';
    }

    logSecurityEventToDB($db, 'CONFIG_CHANGED', $admin_id, 'System / SMTP settings saved; image hosts: ' . ($hosts ? implode(', ', $hosts) : '-') . $passNote);
    if ($problems) {
        setFlash('error', implode(' ', $problems) . ' ' . t('Other settings were saved.'));
    } else {
        setFlash('success', t('Configuration saved successfully.'));
    }
    header('Location: admin_config.php');
    exit;
}

// ---------------------------------------------------------------------
// PAGE
// ---------------------------------------------------------------------
$message = popFlash('success');
$error = popFlash('error');
$debug_log = popFlash('debug');

$smtp = [
    'host'      => getSetting($db, 'smtp_host', ''),
    'port'      => getSetting($db, 'smtp_port', '587'),
    'auth'      => getSetting($db, 'smtp_auth', '1') === '1',
    'user'      => getSetting($db, 'smtp_user', ''),
    'secure'    => getSetting($db, 'smtp_secure', 'tls'),
    'from'      => getSetting($db, 'smtp_from_email', ''),
    'from_name' => getSetting($db, 'smtp_from_name', 'Signature Admin'),
    'has_pass'  => getSetting($db, 'smtp_pass', '') !== '',
];
$default_language = getSetting($db, 'default_language', 'en');
$api_log_mode = apiLogMode($db);
$company = companyFields();
$health = systemHealthChecks();
$own_email = (string)$db->querySingle('SELECT email FROM users WHERE id = ' . $admin_id);
$healthIcons = ['ok' => 'fa-circle-check', 'warn' => 'fa-triangle-exclamation', 'fail' => 'fa-circle-xmark'];

// Scheduled LDAP import
$schedLdapCfg = LdapConfig::load($db);
$ldapReady = LdapSchedule::ldapReady($schedLdapCfg);
$ldapApproved = LdapSchedule::configApproved($db, $schedLdapCfg);
$sched = LdapSchedule::settings($db);
$schedLast = LdapSchedule::lastRun($db);
$schedUsers = [];
$res = $db->query("SELECT id, username, full_name FROM users WHERE is_active = 1 ORDER BY LOWER(COALESCE(NULLIF(full_name, ''), username)), username");
while ($u = $res->fetchArray(SQLITE3_ASSOC)) {
    $schedUsers[(int)$u['id']] = trim((string)$u['full_name']) !== '' && $u['full_name'] !== $u['username']
        ? $u['full_name'] . ' (' . $u['username'] . ')' : $u['username'];
}
$schedTemplates = listSignatureTemplates();
$schedTriggers = ['cron' => t('cron job'), 'cli' => t('command line'), 'web' => t('started by hand')];
$schedBadge = [
    LdapSchedule::STATUS_OK      => ['badge-success', 'fa-circle-check', t('Successful')],
    LdapSchedule::STATUS_BLOCKED => ['badge-warning', 'fa-hand', t('Blocked by the safety brake')],
    LdapSchedule::STATUS_ERROR   => ['badge-danger', 'fa-circle-xmark', t('Failed')],
];
// Absolute path of the CLI script for the cron example (this page is for administrators only).
$schedScript = (string)(realpath(APP_ROOT . '/../tools/ldap_sync.php') ?: 'tools/ldap_sync.php');

/** An on/off switch with the hidden "0" in front, so an unticked switch is sent too. */
function configSwitch(string $name, bool $on, string $label, string $extra = ''): string
{
    return '<label class="switch"><input type="hidden" name="' . e($name) . '" value="0">'
         . '<input type="checkbox" name="' . e($name) . '" value="1"' . ($on ? ' checked' : '') . ' aria-label="' . e($label) . '"' . $extra . '>'
         . '<span class="slider"></span></label>';
}
?>
<!DOCTYPE html>
<html lang="<?= e(currentLang()) ?>" dir="<?= e(langDir()) ?>">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title><?= et('System Configuration') ?> - SubSignature</title>
<?= i18nHead() ?>
<script src="<?= e(assetUrl('js/theme.js')) ?>"></script>
<link rel="stylesheet" href="<?= e(assetUrl('css/theme.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/style.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/all.min.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/dialogs.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/system.css')) ?>">
<?= csrfMeta() ?>
</head>
<body>

<?php include __DIR__ . '/includes/sidebar.php'; ?>

<main class="main-content">
    <header class="page-header">
        <h2><?= et('System Configuration') ?></h2>
        <p><?= et('Manage settings and integrations.') ?></p>
    </header>

    <?= flashAlerts($message, $error) ?>
    <?php if ($debug_log !== ''): ?>
    <?= alertBoxHtml($error !== '' ? 'error' : 'info', '<strong>' . et('SMTP Debug Log') . '</strong><pre class="debug-console">' . e($debug_log) . '</pre>') ?>
    <?php endif; ?>

    <?php require_once __DIR__ . '/includes/settings_index.php'; ?>
    <?= subsigSettingsFinder() ?>

    <form method="POST" action="admin_config.php" data-unsaved-warning>
        <?= csrfField() ?>
        <input type="hidden" name="save_config" value="1">

        <div class="config-grid">
            <!-- General -->
            <section id="cfg-general" class="config-card settings-anchor">
                <h3><i class="fas fa-users-cog" aria-hidden="true"></i> <?= et('General Settings') ?></h3>
                <div class="config-item">
                    <div>
                        <h4><?= et('Active by Default') ?></h4>
                        <p><?= et('New users are active immediately.') ?></p>
                    </div>
                    <?= configSwitch('default_user_active', getSetting($db, 'default_user_active', '1') === '1', t('Active by Default')) ?>
                </div>
                <div class="config-item">
                    <div>
                        <h4><?= et('Allow Self-Registration') ?></h4>
                        <p><?= et('Show the public registration page.') ?></p>
                    </div>
                    <?= configSwitch('allow_registration', registrationAllowed($db), t('Allow Self-Registration')) ?>
                </div>
                <div class="config-item">
                    <div>
                        <h4><label for="default_language"><?= et('Default language') ?></label></h4>
                        <p><?= et('Used when the browser language is not available. Every user can choose their own.') ?></p>
                    </div>
                    <select name="default_language" id="default_language" class="form-input config-input--auto">
                        <?php foreach (availableLanguages() as $code => $langName): ?>
                        <option value="<?= e($code) ?>"<?= $code === $default_language ? ' selected' : '' ?>><?= e($langName) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="config-item">
                    <div>
                        <h4><label for="status_freshness_hours"><i class="fas fa-satellite-dish" aria-hidden="true"></i> <?= et('Agent sync freshness window') ?></label></h4>
                        <p><?= et('How long a signature stays "green" in All Signatures after an agent reports it synced. Older reports turn the status yellow.') ?></p>
                    </div>
                    <div class="config-unit">
                        <input type="number" name="status_freshness_hours" id="status_freshness_hours" class="form-input config-input--number" min="1" max="168" value="<?= (int)getSetting($db, 'status_freshness_hours', '6') ?>">
                        <span><?= et('hours') ?></span>
                    </div>
                </div>
                <div class="config-item">
                    <div>
                        <h4><label for="status_device_retention_days"><i class="fas fa-laptop" aria-hidden="true"></i> <?= et('Forget silent devices after') ?></label></h4>
                        <p><?= et('Devices (agent installations) that have not reported for this long are no longer counted in "2/3 up to date" and are removed - for example a replaced laptop.') ?></p>
                    </div>
                    <div class="config-unit">
                        <input type="number" name="status_device_retention_days" id="status_device_retention_days" class="form-input config-input--number" min="1" max="365" value="<?= (int)statusDeviceRetentionDays($db) ?>">
                        <span><?= et('days') ?></span>
                    </div>
                </div>
                <div class="config-item">
                    <div>
                        <h4><label for="api_log_mode"><i class="fas fa-plug" aria-hidden="true"></i> <?= et('API request log') ?></label></h4>
                        <p><?= et('Which requests of the clients (desktop agent, Domino agent, scripts) appear under System Logs -> API Requests, and how many days they are kept.') ?></p>
                    </div>
                    <div class="config-unit config-unit--wrap">
                        <select name="api_log_mode" id="api_log_mode" class="form-input config-input--auto">
                            <?php foreach (['all' => t('All requests'), 'errors' => t('Only errors'), 'off' => t('Off')] as $value => $label): ?>
                            <option value="<?= e($value) ?>"<?= $api_log_mode === $value ? ' selected' : '' ?>><?= e($label) ?></option>
                            <?php endforeach; ?>
                        </select>
                        <input type="number" name="api_log_retention_days" class="form-input config-input--number" min="1" max="365" value="<?= (int)apiLogRetentionDays($db) ?>" aria-label="<?= et('days') ?>">
                        <span><?= et('days') ?></span>
                    </div>
                </div>
                <div class="config-item config-item--stacked">
                    <div>
                        <h4><label for="image_embed_hosts"><i class="fas fa-images" aria-hidden="true"></i> <?= et('Image hosts for embedding') ?></label></h4>
                        <p><?= et('Clients that cannot load images themselves (e.g. HCL Notes/Domino) can receive the images of a signature embedded through the API. Images from Manage Images are always allowed; images on other servers only from the hosts listed here (one host name per line, https only). Empty = none.') ?></p>
                        <p class="config-note"><i class="fas fa-shield-halved" aria-hidden="true"></i> <?= et('The same list applies to the browser: previews only show pictures from this server and from these hosts - SubSignature never loads anything from other sites.') ?></p>
                    </div>
                    <textarea name="image_embed_hosts" id="image_embed_hosts" class="form-input form-input--code" rows="3" spellcheck="false" dir="ltr" placeholder="www.example.com"><?= e(implode("\n", imageEmbedHosts($db))) ?></textarea>
                </div>
            </section>

            <!-- Company -->
            <section id="cfg-company" class="config-card settings-anchor">
                <h3><i class="fas fa-building" aria-hidden="true"></i> <?= et('Company details') ?></h3>
                <p class="config-intro"><?= eth('Available in every template as {placeholders}. Changes apply to all signatures at once.', ['placeholders' => '<code>{{COMPANY}}</code>, <code>{{WEBSITE}}</code>, <code>{{ADDRESS}}</code>, <code>{{DISCLAIMER}}</code>']) ?></p>
                <div class="form-group-grid">
                    <div>
                        <label class="form-label" for="company_company"><?= et('Company name') ?></label>
                        <input type="text" name="company_company" id="company_company" class="form-input" maxlength="100" value="<?= e($company['company']) ?>">
                    </div>
                    <div>
                        <label class="form-label" for="company_website"><?= et('Website') ?></label>
                        <input type="url" name="company_website" id="company_website" class="form-input" maxlength="200" dir="ltr" placeholder="https://example.com" value="<?= e($company['website']) ?>">
                    </div>
                </div>
                <div class="field-block">
                    <label class="form-label" for="company_address"><?= et('Address') ?></label>
                    <textarea name="company_address" id="company_address" class="form-input" rows="3" maxlength="300"><?= e($company['address']) ?></textarea>
                </div>
                <div class="field-block">
                    <label class="form-label" for="company_disclaimer"><?= et('Legal notice / disclaimer') ?></label>
                    <textarea name="company_disclaimer" id="company_disclaimer" class="form-input" rows="4" maxlength="1000"><?= e($company['disclaimer']) ?></textarea>
                </div>
                <fieldset class="field-block config-fieldset">
                    <legend class="form-label"><?= et('Required fields') ?></legend>
                    <label class="check-line"><input type="checkbox" name="required_role" value="1"<?= getSetting($db, 'required_role', '1') !== '0' ? ' checked' : '' ?>> <?= et('Job title must be filled in') ?></label>
                    <label class="check-line"><input type="checkbox" name="required_phone" value="1"<?= getSetting($db, 'required_phone', '1') !== '0' ? ' checked' : '' ?>> <?= et('Phone number must be filled in') ?></label>
                    <span class="form-hint"><?= et('Name and email are always required. An optional field may stay empty: the templates then leave out its line, including the label (see "Hide when empty" in the Template Editor).') ?></span>
                </fieldset>
                <fieldset class="field-block config-fieldset" id="cfg-addresses">
                    <legend class="form-label"><?= et('Email addresses in signatures') ?></legend>
                    <label class="check-line"><input type="checkbox" name="signature_own_address_only" value="1"<?= addressOwnOnly($db) ? ' checked' : '' ?>> <?= et('Users may only use the email address of their own account') ?></label>
                    <span class="form-hint"><?= et('Recommended. Otherwise a user could put a signature on another person\'s mailbox (Gmail connector, Domino agent). Technicians and administrators may use any address, also in their imports. While this is on, users cannot change their own account address.') ?></span>
                    <label class="form-label form-label--spaced" for="signature_duplicate_policy"><?= et('When an address is already used by an active signature') ?></label>
                    <select name="signature_duplicate_policy" id="signature_duplicate_policy" class="form-input">
                        <option value="deactivate"<?= addressDuplicatePolicy($db) === ADDRESS_POLICY_DEACTIVATE ? ' selected' : '' ?>><?= et('Deactivate older signatures') ?></option>
                        <option value="warn"<?= addressDuplicatePolicy($db) === ADDRESS_POLICY_WARN ? ' selected' : '' ?>><?= et('Only warn') ?></option>
                    </select>
                    <span class="form-hint"><?= et('Applies when a signature is created, imported, edited to a new address or switched on - by hand, CSV or LDAP. Older signatures are deactivated, never deleted. Choose "Only warn" if people keep several signatures per address on purpose (for example one per template for the desktop agent).') ?></span>
                </fieldset>
                <div>
                    <label class="form-label" for="custom_field_label"><?= et('Label of the optional field') ?> <code>{{CUSTOM}}</code></label>
                    <input type="text" name="custom_field_label" id="custom_field_label" class="form-input" maxlength="40" placeholder="<?= et('Additional information') ?>" value="<?= e(getSetting($db, 'custom_field_label', '')) ?>">
                    <span class="form-hint"><?= et('Every signature can have its own value for this field (e.g. department, pronouns, a second address). Empty field = the line is left out where the template uses {{#CUSTOM}}...{{/CUSTOM}}.') ?></span>
                </div>
            </section>

            <!-- SMTP -->
            <section id="cfg-smtp" class="config-card settings-anchor">
                <div class="config-card-head">
                    <h3><i class="fas fa-envelope" aria-hidden="true"></i> <?= et('SMTP Email Server') ?></h3>
                    <button type="button" class="btn btn-sm btn-secondary" data-dialog-open="testEmailModal"><i class="fas fa-paper-plane" aria-hidden="true"></i> <?= et('Test Email') ?></button>
                </div>
                <div class="form-group-grid">
                    <div>
                        <label class="form-label" for="smtp_host"><?= et('SMTP Host') ?></label>
                        <input type="text" name="smtp_host" id="smtp_host" class="form-input" maxlength="255" dir="ltr" spellcheck="false" placeholder="<?= et('smtp.example.com') ?>" value="<?= e($smtp['host']) ?>">
                    </div>
                    <div>
                        <label class="form-label" for="smtp_port"><?= et('SMTP Port') ?></label>
                        <input type="number" name="smtp_port" id="smtp_port" class="form-input" min="1" max="65535" placeholder="587" value="<?= e($smtp['port']) ?>">
                    </div>
                </div>
                <div class="config-item config-item--plain">
                    <div>
                        <h4><?= et('SMTP Authentication') ?></h4>
                        <p><?= et('Enable if server requires login.') ?></p>
                    </div>
                    <?= configSwitch('smtp_auth', $smtp['auth'], t('SMTP Authentication'), ' data-toggle-section="authFields"') ?>
                </div>
                <div id="authFields"<?= $smtp['auth'] ? '' : ' hidden' ?>>
                    <div class="form-group-grid">
                        <div>
                            <label class="form-label" for="smtp_user"><?= et('Username') ?></label>
                            <input type="text" name="smtp_user" id="smtp_user" class="form-input" maxlength="255" autocomplete="off" spellcheck="false" value="<?= e($smtp['user']) ?>">
                        </div>
                        <div>
                            <label class="form-label" for="smtp_pass"><?= et('Password') ?></label>
                            <input type="password" name="smtp_pass" id="smtp_pass" class="form-input" autocomplete="new-password"
                                   placeholder="<?= $smtp['has_pass'] ? '••••••••' : '' ?>">
                            <?php if ($smtp['has_pass']): ?>
                            <span class="form-hint"><?= et('A password is stored. Leave the field empty to keep it.') ?></span>
                            <label class="check-line"><input type="checkbox" name="smtp_pass_remove" value="1"> <?= et('Remove the stored password') ?></label>
                            <?php else: ?>
                            <span class="form-hint"><?= et('No password stored.') ?></span>
                            <?php endif; ?>
                        </div>
                    </div>
                </div>
                <div class="field-block">
                    <label class="form-label" for="smtp_secure"><?= et('Encryption') ?></label>
                    <select name="smtp_secure" id="smtp_secure" class="form-input">
                        <?php foreach (['tls' => t('TLS (Recommended)'), 'ssl' => 'SSL', 'none' => t('None')] as $value => $label): ?>
                        <option value="<?= e($value) ?>"<?= $smtp['secure'] === $value ? ' selected' : '' ?>><?= e($label) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <hr class="config-rule">
                <div class="form-group-grid">
                    <div>
                        <label class="form-label" for="smtp_from_email"><?= et('Sender Email') ?></label>
                        <input type="email" name="smtp_from_email" id="smtp_from_email" class="form-input" maxlength="254" value="<?= e($smtp['from']) ?>">
                    </div>
                    <div>
                        <label class="form-label" for="smtp_from_name"><?= et('Sender Name') ?></label>
                        <input type="text" name="smtp_from_name" id="smtp_from_name" class="form-input" maxlength="100" value="<?= e($smtp['from_name']) ?>">
                    </div>
                </div>
            </section>
        </div>

        <div class="config-save">
            <button type="submit" class="btn btn-primary"><i class="fas fa-save" aria-hidden="true"></i> <?= et('Save Configuration') ?></button>
        </div>
    </form>

    <!-- Scheduled LDAP import (own forms) -->
    <section id="cfg-ldap-schedule" class="config-card config-card--status settings-anchor">
        <h3><i class="fas fa-clock-rotate-left" aria-hidden="true"></i> <?= et('Scheduled LDAP import') ?></h3>
        <p class="config-intro config-intro--flush"><?= et('Imports the directory automatically at the chosen interval, with the connection and attribute mapping of the LDAP Import page. Only signatures that come from the directory are changed - manual and CSV signatures and user accounts are never touched.') ?></p>

        <?php if (!$ldapReady): ?>
        <?= alertBoxHtml('info', eth('The LDAP connection is not set up yet. {link}', ['link' => '<a href="admin_ldap.php#ldap-connection">' . et('Open the LDAP Import page') . '</a>'])) ?>
        <?php elseif ($sched['enabled'] && !$ldapApproved): ?>
        <?= alertBoxHtml('warning', '<strong>' . et('Paused: the LDAP settings were changed.') . '</strong> '
            . eth('Someone changed the connection, filter or attribute mapping after the scheduled import was approved. Check them on the {link}, then click Save here to approve them. Until then no scheduled run writes anything.',
                ['link' => '<a href="admin_ldap.php#ldap-connection">' . et('LDAP Import page') . '</a>'])) ?>
        <?php endif; ?>

        <form method="POST" action="admin_config.php" data-unsaved-warning>
            <?= csrfField() ?>
            <input type="hidden" name="action" value="ldap_schedule_save">
            <div class="config-item">
                <div>
                    <h4><?= et('Run automatically') ?></h4>
                    <p><?= et('Needs a cron job that calls tools/ldap_sync.php (see below).') ?></p>
                </div>
                <?= configSwitch('enabled', $sched['enabled'], t('Run automatically')) ?>
            </div>
            <div class="sched-grid">
                <div>
                    <label class="form-label" for="sched_interval"><?= et('Interval') ?></label>
                    <select name="interval" id="sched_interval" class="form-input">
                        <?php foreach (LdapSchedule::INTERVALS as $hours): ?>
                        <option value="<?= (int)$hours ?>"<?= $sched['interval'] === $hours ? ' selected' : '' ?>><?= e(LdapSchedule::intervalLabel($hours)) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div>
                    <label class="form-label" for="sched_target"><?= et('Assign signatures to') ?></label>
                    <select name="target" id="sched_target" class="form-input">
                        <option value="auto"<?= $sched['target'] === 'auto' ? ' selected' : '' ?>><?= et('Automatically by email address') ?></option>
                        <?php foreach ($schedUsers as $uid => $label): ?>
                        <option value="<?= (int)$uid ?>"<?= $sched['target'] === (string)$uid ? ' selected' : '' ?>><?= e($label) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div>
                    <label class="form-label" for="sched_template"><?= et('Template for new signatures') ?></label>
                    <select name="template" id="sched_template" class="form-input">
                        <option value=""><?= et('System default') ?></option>
                        <?php foreach ($schedTemplates as $file): ?>
                        <option value="<?= e($file) ?>"<?= $sched['template'] === $file ? ' selected' : '' ?>><?= e(templateDisplayName($file)) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div>
                    <label class="form-label" for="sched_brake"><?= et('Safety brake') ?></label>
                    <select name="brake" id="sched_brake" class="form-input">
                        <?php foreach (LdapSchedule::BRAKES as $pct): ?>
                        <option value="<?= (int)$pct ?>"<?= $sched['brake'] === $pct ? ' selected' : '' ?>><?= $pct === 0 ? et('Off') : e(t('Stop above {percent} % changes', ['percent' => $pct])) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
            </div>
            <p class="form-hint form-hint--block"><?= et('Safety brake: if a run would create, update or deactivate more signatures than this share of the existing directory signatures (for example after a wrong filter), nothing is written and the run is reported as blocked. It applies from 10 directory signatures on.') ?></p>
            <div class="config-item">
                <div>
                    <h4><?= et('Import new directory entries automatically') ?></h4>
                    <p><?= et('Off: only signatures that were already imported from the directory are updated. Entries without an email address are always ignored.') ?></p>
                </div>
                <?= configSwitch('create_new', $sched['create_new'], t('Import new directory entries automatically')) ?>
            </div>
            <div class="config-item">
                <div>
                    <h4><?= et('Deactivate signatures of entries that left the directory') ?></h4>
                    <p><?= et('They are switched off, never deleted, and switched on again when the entry comes back. Signatures you switched off by hand stay off.') ?></p>
                </div>
                <?= configSwitch('deactivate', $sched['deactivate'], t('Deactivate signatures of entries that left the directory')) ?>
            </div>
            <div class="config-save config-save--compact">
                <button type="submit" class="btn btn-primary"><i class="fas fa-save" aria-hidden="true"></i> <?= et('Save') ?></button>
            </div>
        </form>

        <hr class="config-rule">
        <h4 class="sched-heading"><?= et('Last run') ?></h4>
        <?php if ($schedLast['started'] > 0): $badge = $schedBadge[$schedLast['status']] ?? $schedBadge[LdapSchedule::STATUS_ERROR]; ?>
        <p class="sched-last">
            <span class="badge <?= e($badge[0]) ?>"><i class="fas <?= e($badge[1]) ?>" aria-hidden="true"></i> <?= e($badge[2]) ?></span>
            <span class="cell-muted"><?= e(date('Y-m-d H:i', $schedLast['started'])) ?> &middot; <?= e($schedTriggers[$schedLast['trigger']] ?? $schedLast['trigger']) ?></span>
        </p>
        <p class="sched-text"><?= e(LdapSchedule::describe($schedLast)) ?></p>
        <?php else: ?>
        <p class="sched-text cell-muted"><?= et('No run yet.') ?></p>
        <?php endif; ?>

        <?php if ($ldapReady): ?>
        <form method="POST" action="admin_config.php" class="sched-actions">
            <?= csrfField() ?>
            <input type="hidden" name="action" value="ldap_schedule_run">
            <button type="submit" name="mode" value="dry" class="btn btn-secondary"><i class="fas fa-eye" aria-hidden="true"></i> <?= et('Preview (writes nothing)') ?></button>
            <button type="submit" name="mode" value="run" class="btn btn-secondary" data-confirm="<?= et('Run the LDAP import now with the saved settings?') ?>"><i class="fas fa-play" aria-hidden="true"></i> <?= et('Run now') ?></button>
            <?php if ($schedLast['status'] === LdapSchedule::STATUS_BLOCKED): ?>
            <button type="submit" name="mode" value="force" class="btn btn-danger" data-confirm="<?= et('The safety brake stopped the last run. Only continue if the changes are intended (e.g. many people really left). Run anyway?') ?>"><i class="fas fa-triangle-exclamation" aria-hidden="true"></i> <?= et('Run anyway (ignore safety brake)') ?></button>
            <?php endif; ?>
        </form>
        <?php endif; ?>

        <details class="sched-cron">
            <summary><i class="fas fa-terminal" aria-hidden="true"></i> <?= et('Set up the cron job') ?></summary>
            <p><?= et('Call the script every 15 minutes as the web server user; it only imports when the schedule is on and the interval has passed. Example for /etc/cron.d/subsignature:') ?></p>
            <pre class="sched-code" dir="ltr"><?= e('0,15,30,45 * * * * www-data php ' . $schedScript . ' --quiet') ?></pre>
            <p><?= et('Test it first with --dry-run (shows the changes, writes nothing). With --quiet the script only prints something when a run failed or was blocked, so cron mails reach you only then.') ?></p>
        </details>
    </section>

    <!-- System status (read only) -->
    <section id="cfg-status" class="config-card config-card--status settings-anchor">
        <h3><i class="fas fa-heart-pulse" aria-hidden="true"></i> <?= et('System status') ?></h3>
        <div class="table-scroll">
            <table class="health-table">
                <?php foreach ($health as $row): $status = isset($healthIcons[$row['status']]) ? $row['status'] : 'fail'; ?>
                <tr>
                    <td class="health-status health-<?= e($status) ?>"><i class="fas <?= $healthIcons[$status] ?>" aria-hidden="true"></i><span class="sr-only"><?= e($status) ?></span></td>
                    <td><strong><?= e($row['label']) ?></strong></td>
                    <td class="cell-muted"><?= e($row['detail']) ?></td>
                </tr>
                <?php endforeach; ?>
            </table>
        </div>
    </section>
</main>

<div id="testEmailModal" class="modal-overlay" role="dialog" aria-modal="true" aria-labelledby="testEmailTitle" hidden>
    <div class="modal-box">
        <button type="button" class="modal-close" data-dialog-close aria-label="<?= et('Close') ?>">&times;</button>
        <div class="modal-header">
            <h3 id="testEmailTitle"><i class="fas fa-vial modal-title-icon" aria-hidden="true"></i> <?= et('Send Test Email') ?></h3>
            <p class="modal-text"><?= et('Check your configuration.') ?></p>
        </div>
        <form method="POST" action="admin_config.php">
            <?= csrfField() ?>
            <input type="hidden" name="action" value="test_email">
            <div class="modal-field">
                <label class="form-label" for="test_recipient"><?= et('Recipient') ?></label>
                <input type="email" name="test_recipient" id="test_recipient" class="form-input" required maxlength="254" placeholder="your@email.com" value="<?= e($own_email) ?>">
            </div>
            <label class="check-line">
                <input type="checkbox" name="show_debug_log" value="1">
                <span><?= et('Show detailed SMTP connection log') ?></span>
            </label>
            <span class="form-hint"><?= et('Only use if connection fails. May contain technical details.') ?></span>
            <div class="modal-actions">
                <button type="button" class="btn btn-secondary" data-dialog-close><?= et('Cancel') ?></button>
                <button type="submit" class="btn btn-primary"><?= et('Send Test') ?></button>
            </div>
        </form>
    </div>
</div>

<script src="<?= e(assetUrl('js/dialogs.js')) ?>"></script>
<script src="<?= e(assetUrl('js/post-action.js')) ?>"></script>
<script src="<?= e(assetUrl('js/config.js')) ?>"></script>
<script src="<?= e(assetUrl('js/settings-search.js')) ?>" defer></script>
</body>
</html>
