<?php
/**
 * index.php - login page and login handler.
 *
 * Wrong and unknown user names get the same answer and take the same time;
 * failed attempts are limited per address (10 in 5 minutes) and per account
 * (5 in 15 minutes, also for unknown names). A deactivated account is only
 * named after the right password. Signing in starts a new session id. Every
 * POST needs the CSRF token and is answered with a redirect, so reloading the
 * page never sends the password again. No inline script (CSP_STRICT_SCRIPTS).
 */
define('CSP_STRICT_SCRIPTS', true);
require_once 'includes/config.php';

if (isLoggedIn()) {
    header('Location: generator.php');
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = cleanText($_POST['username'] ?? '', 64);
    $password = is_string($_POST['password'] ?? null) ? $_POST['password'] : '';
    $error = '';

    if (!verifyCSRFToken($_POST['csrf_token'] ?? '')) {
        $error = t('Security violation: invalid session. Please reload the page.');
        logSecurityEventToDB($db, 'CSRF_FAILED', null, 'Login form');
    } elseif (rateLimitIsBlocked('login_ip', 10, 300)) {
        // Per-address throttle (counts failed attempts only).
        $error = t('Too many login attempts. Please try again in 5 minutes.');
        logSecurityEventToDB($db, 'RATE_LIMIT_EXCEEDED', null, 'Action: login_ip');
    } elseif (isAccountLocked($db, $username)) {
        // Per-name throttle; applies to unknown names too, so it does not
        // reveal which accounts exist.
        $error = t('Too many failed attempts for this account. Try again in 15 minutes.');
        logSecurityEventToDB($db, 'ACCOUNT_LOCKED', null, 'User: ' . $username);
    } else {
        $stmt = $db->prepare('SELECT id, username, password_hash, role, full_name, email, is_active FROM users WHERE username = ?');
        $stmt->bindValue(1, $username, SQLITE3_TEXT);
        $user = $stmt->execute()->fetchArray(SQLITE3_ASSOC);

        // Always one password_verify(), so unknown and known accounts take the same time.
        $passwordOk = password_verify($password, $user ? $user['password_hash'] : DUMMY_PASSWORD_HASH) && $user;

        if ($passwordOk && (int)$user['is_active'] === 1) {
            if (password_needs_rehash($user['password_hash'], PASSWORD_DEFAULT)) {
                $user['password_hash'] = password_hash($password, PASSWORD_DEFAULT);
                $re = $db->prepare('UPDATE users SET password_hash = ? WHERE id = ?');
                $re->bindValue(1, $user['password_hash'], SQLITE3_TEXT);
                $re->bindValue(2, (int)$user['id'], SQLITE3_INTEGER);
                $re->execute();
            }
            startUserSession($user);
            rateLimitReset('login_user', mb_strtolower($username, 'UTF-8'));
            logLoginAttempt($db, $username, true);
            if (random_int(1, 100) === 1) {
                pruneOldLogs($db);
            }
            header('Location: generator.php');
            exit;
        }

        if ($passwordOk) {
            // Right password but deactivated account: only now it is safe to
            // say so (the caller proved they know the password).
            $error = t('Your account is deactivated. Please contact the administrator.');
        } else {
            usleep(random_int(100000, 300000));
            $error = t('Invalid username or password!');
        }
        rateLimitHit('login_ip', 300);
        rateLimitHit('login_user', 900, mb_strtolower($username, 'UTF-8'));
        logLoginAttempt($db, $username, false);
    }

    $_SESSION['failed_logins'] = ($_SESSION['failed_logins'] ?? 0) + 1;
    $_SESSION['login_name'] = $username; // shown again once, never the password
    setFlash('error', $error);
    header('Location: index.php');
    exit;
}

// ---------------------------------------------------------------------
// PAGE
// ---------------------------------------------------------------------
$error = popFlash('error');
$name = (string)($_SESSION['login_name'] ?? '');
unset($_SESSION['login_name']);
$failed = (int)($_SESSION['failed_logins'] ?? 0);
$csrf_token = generateCSRFToken();
$pageConfig = ['i18n' => ['show' => t('Show password'), 'hide' => t('Hide password'), 'busy' => t('Signing in...')]];
?>
<!DOCTYPE html>
<html lang="<?= e(currentLang()) ?>" dir="<?= e(langDir()) ?>">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title><?= et('Login') ?> - SubSignature</title>
<?= i18nHead() ?>
<script src="<?= e(assetUrl('js/theme.js')) ?>"></script>
<link rel="stylesheet" href="<?= e(assetUrl('css/theme.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/all.min.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/auth.css')) ?>">
</head>
<body class="auth-body">
    <?= langSwitcher(true) ?>
    <main class="auth-box">
        <img src="img/subsig.svg" alt="" class="auth-logo">
        <h1 class="auth-title">SubSignature</h1>
        <p class="auth-tagline"><?= et('Professional Email Signatures') ?></p>

        <?php if (($_GET['error'] ?? '') === 'deactivated'): ?>
            <?= alertBoxHtml('error', '<strong>' . et('Account Deactivated') . '</strong><br>' . et('Contact administrator.')) ?>
        <?php endif; ?>
        <?php if (($_GET['msg'] ?? '') === 'loggedout'): ?>
            <?= alertBoxHtml('success', '<strong>' . et('Logged Out') . '</strong><br>' . et('See you soon.')) ?>
        <?php endif; ?>
        <?php if (isset($_GET['timeout'])): ?>
            <?= alertBox('info', t('Your session has expired. Please sign in again.')) ?>
        <?php endif; ?>
        <?php if ($failed > 0): ?>
            <div class="failed-attempts" role="status">
                <i class="fas fa-exclamation-triangle" aria-hidden="true"></i>
                <?= et('Failed attempts: {count}', ['count' => $failed]) ?>
            </div>
        <?php endif; ?>
        <?php if ($error !== ''): ?>
            <?= alertBox('error', $error) ?>
        <?php endif; ?>

        <form method="POST" action="index.php" id="loginForm">
            <input type="hidden" name="csrf_token" value="<?= e($csrf_token) ?>">

            <div class="auth-field">
                <label class="auth-label" for="usernameInput"><i class="fas fa-user" aria-hidden="true"></i> <?= et('Username') ?></label>
                <input type="text" name="username" id="usernameInput" class="auth-input" placeholder="<?= et('Enter username') ?>"
                       required autofocus autocomplete="username" autocapitalize="off" spellcheck="false" maxlength="64" value="<?= e($name) ?>">
            </div>
            <div class="auth-field">
                <label class="auth-label" for="password"><i class="fas fa-lock" aria-hidden="true"></i> <?= et('Password') ?></label>
                <div class="password-field">
                    <input type="password" name="password" id="password" class="auth-input" placeholder="<?= et('Enter password') ?>"
                           required autocomplete="current-password" maxlength="200">
                    <button type="button" class="toggle-password" data-toggle-password="password" aria-pressed="false"
                            aria-label="<?= et('Show password') ?>" title="<?= et('Show password') ?>"><i class="fas fa-eye" aria-hidden="true"></i></button>
                </div>
            </div>

            <button type="submit" class="auth-btn" id="loginBtn">
                <i class="fas fa-sign-in-alt" aria-hidden="true"></i> <span class="btn-label"><?= et('Sign In') ?></span>
            </button>
        </form>

        <?php if (registrationAllowed($db)): ?>
        <p class="auth-footer"><?= eth('New user? {link}', ['link' => '<a href="register.php">' . et('Create account') . '</a>']) ?></p>
        <?php endif; ?>
    </main>

<?= jsonDataBlock('passwordToolsConfig', $pageConfig) ?>
<script src="<?= e(assetUrl('js/password-tools.js')) ?>"></script>
<script src="<?= e(assetUrl('js/login.js')) ?>"></script>
</body>
</html>
