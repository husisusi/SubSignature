<?php
/**
 * change_password.php - a signed-in user changes their own password.
 *
 * Needs the current password (five wrong tries per account in 15 minutes);
 * the new one follows the password policy. Other sessions of the account end
 * with the change (password fingerprint), this one continues with a fresh
 * session id. POST + CSRF, answered with a redirect. The page contains no
 * inline script (CSP_STRICT_SCRIPTS); the helpers are js/password-tools.js.
 */
define('CSP_STRICT_SCRIPTS', true);
require_once 'includes/config.php';
require_once 'includes/account.php';
requireLogin();

$user_id = (int)$_SESSION['user_id'];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    requireCsrf();
    // Passwords are not trimmed: spaces are valid characters.
    $field = function (string $name): string {
        return is_string($_POST[$name] ?? null) ? $_POST[$name] : '';
    };
    [$newHash, $problem, $wrong] = accountChangePassword($db, $user_id, $field('current_password'), $field('new_password'), $field('confirm_password'));
    if ($newHash !== null) {
        session_regenerate_id(true);
        $_SESSION['pw_fp'] = passwordFingerprint($newHash);
        logSecurityEventToDB($db, 'PASSWORD_CHANGED', $user_id, 'Self-service');
        setFlash('success', t('Password successfully changed!'));
    } else {
        if ($wrong) {
            usleep(random_int(500000, 1000000)); // slows down guessing
        }
        setFlash('error', $problem);
    }
    header('Location: change_password.php');
    exit;
}

$message = popFlash('success');
$error = popFlash('error');
$pageConfig = ['i18n' => [
    'empty'    => t('Enter new password'),
    'weak'     => t('Weak'),
    'fair'     => t('Fair'),
    'good'     => t('Good'),
    'strong'   => t('Strong'),
    'show'     => t('Show password'),
    'hide'     => t('Hide password'),
    'mismatch' => t('New passwords do not match!'),
]];
?>
<!DOCTYPE html>
<html lang="<?= e(currentLang()) ?>" dir="<?= e(langDir()) ?>">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title><?= et('Change Password') ?> - SubSignature</title>
<?= i18nHead() ?>
<script src="<?= e(assetUrl('js/theme.js')) ?>"></script>
<link rel="stylesheet" href="<?= e(assetUrl('css/theme.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/style.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/all.min.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/account.css')) ?>">
</head>
<body>

<?php include __DIR__ . '/includes/sidebar.php'; ?>

<main class="main-content">
    <header class="page-header">
        <h2><?= et('Change Password') ?></h2>
        <p><?= et('Update your credentials to keep your account secure.') ?></p>
    </header>

    <?= flashAlerts($message, $error) ?>
    <div data-alert-host></div>

    <div class="account-layout">
        <section class="card">
            <div class="card-header">
                <h3><i class="fas fa-lock" aria-hidden="true"></i> <?= et('Security Credentials') ?></h3>
            </div>

            <form method="POST" action="change_password.php" data-unsaved-warning data-password-match="new_password confirm_password">
                <?= csrfField() ?>
                <!-- Tells password managers which account the new password belongs to. -->
                <input type="text" name="username" value="<?= e((string)($_SESSION['username'] ?? '')) ?>" autocomplete="username" hidden>

                <div class="form-group">
                    <label for="current_password"><?= et('Current Password') ?></label>
                    <div class="password-field">
                        <input type="password" id="current_password" name="current_password" required maxlength="200" autocomplete="current-password">
                        <button type="button" class="toggle-password" data-toggle-password="current_password" aria-pressed="false"
                                aria-label="<?= et('Show password') ?>" title="<?= et('Show password') ?>"><i class="fas fa-eye" aria-hidden="true"></i></button>
                    </div>
                </div>

                <hr class="account-rule">

                <div class="form-group">
                    <label for="new_password"><?= et('New Password') ?></label>
                    <div class="password-field">
                        <input type="password" id="new_password" name="new_password" required maxlength="200" autocomplete="new-password" data-strength-meter="pwStrength">
                        <button type="button" class="toggle-password" data-toggle-password="new_password" aria-pressed="false"
                                aria-label="<?= et('Show password') ?>" title="<?= et('Show password') ?>"><i class="fas fa-eye" aria-hidden="true"></i></button>
                    </div>
                    <div id="pwStrength" class="strength" data-level="empty">
                        <div class="strength-meter"><div class="strength-fill"></div></div>
                        <div class="strength-text" id="strengthText" aria-live="polite"><?= et('Enter new password') ?></div>
                    </div>
                </div>

                <div class="form-group">
                    <label for="confirm_password"><?= et('Confirm New Password') ?></label>
                    <div class="password-field">
                        <input type="password" id="confirm_password" name="confirm_password" required maxlength="200" autocomplete="new-password">
                        <button type="button" class="toggle-password" data-toggle-password="confirm_password" aria-pressed="false"
                                aria-label="<?= et('Show password') ?>" title="<?= et('Show password') ?>"><i class="fas fa-eye" aria-hidden="true"></i></button>
                    </div>
                </div>

                <div class="form-actions">
                    <a href="profile.php" class="btn btn-secondary"><?= et('Cancel') ?></a>
                    <button type="submit" class="btn btn-primary"><i class="fas fa-save" aria-hidden="true"></i> <?= et('Update Password') ?></button>
                </div>
            </form>
        </section>

        <aside>
            <div class="security-tips">
                <h4><i class="fas fa-shield-alt" aria-hidden="true"></i> <?= et('Password Guidelines') ?></h4>
                <ul>
                    <li><?= et('At least 8 characters long') ?></li>
                    <li><?= et('Include uppercase & lowercase letters') ?></li>
                    <li><?= et('Include at least one number') ?></li>
                    <li><?= et('At most {bytes} bytes - longer passwords are cut off by the storage method.', ['bytes' => PASSWORD_MAX_BYTES]) ?></li>
                    <li><?= et('Avoid using your name or email') ?></li>
                </ul>
            </div>
            <div class="card account-note">
                <i class="fas fa-key account-note-icon" aria-hidden="true"></i>
                <p><?= et('Changing your password will not affect existing signatures, but you will need to use the new password for your next login.') ?></p>
                <p><?= et('Your other open sessions (other browsers or devices) are signed out.') ?></p>
            </div>
        </aside>
    </div>
</main>

<?= jsonDataBlock('passwordToolsConfig', $pageConfig) ?>
<script src="<?= e(assetUrl('js/alerts.js')) ?>"></script>
<script src="<?= e(assetUrl('js/password-tools.js')) ?>"></script>
</body>
</html>
