<?php
/**
 * install.php - one-time installer that creates the first administrator.
 *
 * It locks itself for good as soon as an administrator exists (checked again
 * inside the transaction, so two installs at the same moment cannot both
 * succeed). Run it right after deployment, or restrict access to it until
 * you have done so. POST + CSRF. No inline script (CSP_STRICT_SCRIPTS): the
 * success page continues with a meta refresh and a link.
 */
define('CSP_STRICT_SCRIPTS', true);

// Translation helpers are needed even when the pre-flight checks fail.
require_once __DIR__ . '/includes/helpers.php';
require_once __DIR__ . '/includes/i18n.php';

$error = '';
$success = false;
$locked = false;

// ---------------------------------------------------------------------
// 1. PRE-FLIGHT CHECKS (before the application core is loaded)
// ---------------------------------------------------------------------
$data_dir = getenv('SUBSIG_DATA_DIR') ?: (__DIR__ . '/../private_data');
$tpl_dir  = __DIR__ . '/templates';

/** An existing path must be writable, a missing one must be creatable. */
function installWritable(string $path): bool
{
    return file_exists($path) ? is_writable($path) : is_writable(dirname($path));
}

$requirements = [
    'PHP Version >= 8.0'           => version_compare(PHP_VERSION, '8.0.0', '>='),
    'SQLite3 Extension'            => extension_loaded('sqlite3'),
    'MBString Extension'           => extension_loaded('mbstring'),
    'ZIP Extension'                => extension_loaded('zip'),
    'JSON Extension'               => extension_loaded('json'),
    'Data Directory Writable'      => installWritable($data_dir),
    'Templates Directory Writable' => installWritable($tpl_dir),
];
$allRequirementsMet = !in_array(false, $requirements, true);

// ---------------------------------------------------------------------
// 2. LOAD THE APPLICATION CORE
// ---------------------------------------------------------------------
$csrf_token = '';
if ($allRequirementsMet) {
    try {
        require_once 'includes/config.php';
        if ((int)$db->querySingle("SELECT COUNT(*) FROM users WHERE role = 'admin'") > 0) {
            http_response_code(403);
            $locked = true;
        } else {
            $csrf_token = generateCSRFToken();
        }
    } catch (Exception $e) {
        error_log('Installer error: ' . $e->getMessage());
        $error = t('Critical database error. Check the PHP error log.');
        $allRequirementsMet = false;
    }
}

// ---------------------------------------------------------------------
// 3. INSTALLATION
// ---------------------------------------------------------------------
$username = '';
$email = '';
if ($allRequirementsMet && !$locked && $_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = cleanText($_POST['username'] ?? '', 64);
    $email    = cleanText($_POST['email'] ?? '', 254);
    if (!verifyCSRFToken($_POST['csrf_token'] ?? '')) {
        $error = t('Security violation: invalid CSRF token. Please reload the page.');
    } else {
        $password = is_string($_POST['password'] ?? null) ? $_POST['password'] : '';
        $confirm  = is_string($_POST['confirm_password'] ?? null) ? $_POST['confirm_password'] : '';
        $policy = validatePasswordPolicy($password);

        if ($username === '' || $password === '' || $confirm === '') {
            $error = t('All fields are required.');
        } elseif (!isValidUsername($username)) {
            $error = t('Username must be 3-64 characters (letters, numbers, . _ - @ only).');
        } elseif ($email !== '' && !filter_var($email, FILTER_VALIDATE_EMAIL)) {
            $error = t('Invalid email address format.');
        } elseif ($password !== $confirm) {
            $error = t('Passwords do not match.');
        } elseif ($policy) {
            $error = t('Password too weak: {details}.', ['details' => implode('; ', $policy)]);
        } else {
            try {
                $db->exec('BEGIN IMMEDIATE');
                if ((int)$db->querySingle("SELECT COUNT(*) FROM users WHERE role = 'admin'") > 0) {
                    $db->exec('ROLLBACK');
                    http_response_code(403);
                    $locked = true;
                } else {
                    $stmt = $db->prepare("INSERT INTO users (username, password_hash, email, full_name, role, is_active)
                                          VALUES (?, ?, ?, 'System Administrator', 'admin', 1)");
                    $stmt->bindValue(1, $username, SQLITE3_TEXT);
                    $stmt->bindValue(2, password_hash($password, PASSWORD_DEFAULT), SQLITE3_TEXT);
                    $stmt->bindValue(3, $email, SQLITE3_TEXT);
                    $stmt->execute();
                    $user_id = (int)$db->lastInsertRowID();
                    $stmt = $db->prepare('INSERT INTO user_settings (user_id) VALUES (?)');
                    $stmt->bindValue(1, $user_id, SQLITE3_INTEGER);
                    $stmt->execute();
                    $db->exec('COMMIT');

                    logSecurityEventToDB($db, 'INSTALLATION_SUCCESS', $user_id, 'Admin created: ' . $username);
                    // Sign the new administrator in (new session id).
                    $stmt = $db->prepare('SELECT * FROM users WHERE id = ?');
                    $stmt->bindValue(1, $user_id, SQLITE3_INTEGER);
                    startUserSession($stmt->execute()->fetchArray(SQLITE3_ASSOC));
                    $success = true;
                }
            } catch (Exception $e) {
                @$db->exec('ROLLBACK');
                error_log('Installer error: ' . $e->getMessage());
                $error = t('System error. Check the PHP error log.');
            }
        }
    }
    $csrf_token = generateCSRFToken();
}

/** Asset address with a cache key (assetUrl() needs the core, which may be missing here). */
function installAsset(string $path): string
{
    return $path . '?v=' . (int)@filemtime(__DIR__ . '/' . $path);
}
?>
<!DOCTYPE html>
<html lang="<?= e(currentLang()) ?>" dir="<?= e(langDir()) ?>">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title><?= et('Installation') ?> - SubSignature</title>
<?php if ($success): ?><meta http-equiv="refresh" content="3;url=generator.php"><?php endif; ?>
<?= i18nHead() ?>
<script src="<?= e(installAsset('js/theme.js')) ?>"></script>
<link rel="stylesheet" href="<?= e(installAsset('css/theme.css')) ?>">
<link rel="stylesheet" href="<?= e(installAsset('css/all.min.css')) ?>">
<link rel="stylesheet" href="<?= e(installAsset('css/auth.css')) ?>">
</head>
<body class="auth-body">
<?php if (!$locked && !$success && function_exists('langSwitcher')): ?><?= langSwitcher(true) ?><?php endif; ?>

<main class="auth-box auth-box--wide">
<?php if ($locked): ?>
    <img src="img/subsig.svg" alt="" class="auth-logo">
    <h1 class="auth-title"><?= et('System already installed') ?></h1>
    <p class="auth-text"><?= et('An administrator account exists. Delete the database file in private_data if you really want to reinstall.') ?></p>
    <a href="index.php" class="auth-btn auth-btn--link"><i class="fas fa-sign-in-alt" aria-hidden="true"></i> <?= et('Go to Login') ?></a>

<?php elseif ($success): ?>
    <div class="install-success" role="status">
        <i class="fas fa-circle-check install-success-icon" aria-hidden="true"></i>
        <h1 class="auth-title"><?= et('Success!') ?></h1>
        <p class="auth-text"><?= et('System installed successfully.') ?><br><?= et('Redirecting to Dashboard...') ?></p>
        <div class="install-progress"><div class="install-progress-fill"></div></div>
        <a href="generator.php" class="auth-btn auth-btn--link"><?= et('Continue') ?></a>
    </div>

<?php else: ?>
    <div class="install-head">
        <img src="img/subsig.svg" alt="" class="auth-logo auth-logo--large">
        <h1 class="auth-title"><?= et('System Installation') ?></h1>
        <p class="auth-tagline"><?= et('Setup your Admin Account') ?></p>
    </div>

    <section class="install-section">
        <h2 class="install-section-title"><i class="fas fa-server" aria-hidden="true"></i> <?= et('System Check') ?></h2>
        <ul class="req-list">
            <?php foreach ($requirements as $label => $met): ?>
            <li class="req-item">
                <span><?= e($label) ?></span>
                <span class="req-status <?= $met ? 'req-status--ok' : 'req-status--fail' ?>">
                    <i class="fas <?= $met ? 'fa-check' : 'fa-xmark' ?>" aria-hidden="true"></i> <?= $met ? 'OK' : 'FAIL' ?>
                </span>
            </li>
            <?php endforeach; ?>
        </ul>
    </section>

    <?php if ($allRequirementsMet): ?>
    <form method="POST" action="install.php" class="install-section">
        <input type="hidden" name="csrf_token" value="<?= e($csrf_token) ?>">
        <h2 class="install-section-title"><i class="fas fa-user-shield" aria-hidden="true"></i> <?= et('Create Administrator') ?></h2>

        <?php if ($error !== ''): ?><?= alertBox('error', $error) ?><?php endif; ?>

        <div class="auth-field">
            <label class="auth-label" for="inst_username"><?= et('Username') ?></label>
            <input type="text" id="inst_username" name="username" class="auth-input" required maxlength="64" autocomplete="username"
                   autocapitalize="off" spellcheck="false" placeholder="<?= et('admin') ?>" value="<?= e($username) ?>">
        </div>
        <div class="auth-field">
            <label class="auth-label" for="inst_email"><?= et('Email Address') ?></label>
            <input type="email" id="inst_email" name="email" class="auth-input" maxlength="254" autocomplete="email" placeholder="admin@example.com" value="<?= e($email) ?>">
        </div>
        <div class="auth-field">
            <label class="auth-label" for="inst_password"><?= et('Password') ?></label>
            <input type="password" id="inst_password" name="password" class="auth-input" required maxlength="200" autocomplete="new-password" placeholder="<?= et('Strong password') ?>">
            <span class="auth-hint"><?= et('Min. 8 chars, 1 uppercase, 1 lowercase, 1 number') ?></span>
        </div>
        <div class="auth-field">
            <label class="auth-label" for="inst_confirm"><?= et('Confirm Password') ?></label>
            <input type="password" id="inst_confirm" name="confirm_password" class="auth-input" required maxlength="200" autocomplete="new-password" placeholder="<?= et('Repeat password') ?>">
        </div>
        <button type="submit" class="auth-btn"><i class="fas fa-rocket" aria-hidden="true"></i> <?= et('Install & Create Admin') ?></button>
    </form>
    <?php else: ?>
        <?php if ($error !== ''): ?><?= alertBox('error', $error) ?><?php endif; ?>
        <?= alertBoxHtml('error', '<strong>' . et('Installation Blocked:') . '</strong><br>' . et('Please resolve the system requirements marked as FAIL above before proceeding.')) ?>
        <a href="install.php" class="auth-btn auth-btn--link"><i class="fas fa-rotate" aria-hidden="true"></i> <?= et('Check Again') ?></a>
    <?php endif; ?>
<?php endif; ?>
</main>
</body>
</html>
