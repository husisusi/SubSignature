<?php
/**
 * register.php - public self-registration and "Create user" for administrators.
 *
 * Public sign-up only while it is switched on in the settings; a public
 * account is always a normal user with the default status, whatever is
 * posted. Role and status are chosen only in the administrators' mode, which
 * re-checks the administrator role (requireAdmin). Every POST needs the CSRF
 * token; public attempts are limited. A successful POST is answered with a
 * redirect, so reloading the page never sends the form again. The page
 * contains no inline script (CSP_STRICT_SCRIPTS).
 */
define('CSP_STRICT_SCRIPTS', true);
require_once 'includes/config.php';

// Administrators' mode needs a verified administrator session (role re-read from the database).
$admin_create = false;
if (isLoggedIn() && ($_GET['admin'] ?? '') === '1') {
    requireAdmin();
    $admin_create = true;
} elseif (isLoggedIn()) {
    header('Location: generator.php');
    exit;
}

// Public registration can be switched off in the system configuration.
if (!$admin_create && !registrationAllowed($db)) {
    header('Location: index.php');
    exit;
}

$self_url = $admin_create ? 'register.php?admin=1' : 'register.php';
// Default status for new accounts (configurable): 1 = active, 0 = needs approval.
$default_active = getSetting($db, 'default_user_active', '1') === '1' ? 1 : 0;

$error = '';
$username = '';
$email = '';
$full_name = '';
$new_role = ROLE_USER;
$status = $default_active;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    requireCsrf();

    // Only real submissions count against the limit (a page view does not).
    if (!$admin_create && !checkRateLimit('registration', 5, 900)) {
        http_response_code(429);
        $error = t('Too many registration attempts. Please try again later.');
    } else {
        $username = cleanText($_POST['username'] ?? '', 64);
        $password = is_string($_POST['password'] ?? null) ? $_POST['password'] : '';
        $confirm  = is_string($_POST['confirm_password'] ?? null) ? $_POST['confirm_password'] : '';
        $email    = cleanText($_POST['email'] ?? '', 254);
        $full_name = cleanText($_POST['full_name'] ?? '', 100);
        // Role and status: only an administrator chooses them (role from a fixed list).
        if ($admin_create) {
            $new_role = is_string($_POST['new_role'] ?? null) ? $_POST['new_role'] : ROLE_USER;
            $status = ($_POST['user_status'] ?? (string)$default_active) === '1' ? 1 : 0;
        }

        $policy = validatePasswordPolicy($password);
        if ($username === '' || $password === '' || $confirm === '') {
            $error = t('All mandatory fields are required.');
        } elseif (!isValidUsername($username)) {
            $error = t('Username must be 3-64 characters (letters, numbers, . _ - @ only).');
        } elseif ($password !== $confirm) {
            $error = t('Passwords do not match.');
        } elseif ($policy) {
            $error = t('Password too weak: {details}.', ['details' => implode('; ', $policy)]);
        } elseif ($email !== '' && !filter_var($email, FILTER_VALIDATE_EMAIL)) {
            $error = t('Invalid email address format.');
        } elseif (!isValidRole($new_role)) {
            $error = t('Invalid role.');
            $new_role = ROLE_USER;
        }

        if ($error === '') {
            try {
                // Case-insensitive: "Admin" next to "admin", or the same address in
                // other capitals, would be a look-alike of an existing account.
                $stmt = $db->prepare("SELECT COUNT(*) FROM users WHERE LOWER(username) = LOWER(?) OR (email != '' AND LOWER(email) = LOWER(?))");
                $stmt->bindValue(1, $username, SQLITE3_TEXT);
                $stmt->bindValue(2, $email, SQLITE3_TEXT);
                if ((int)$stmt->execute()->fetchArray(SQLITE3_NUM)[0] > 0) {
                    usleep(random_int(100000, 300000));
                    $error = t('Username or Email already exists.');
                } else {
                    $db->exec('BEGIN IMMEDIATE');
                    try {
                        $stmt = $db->prepare("INSERT INTO users (username, password_hash, email, full_name, role, is_active, created_at)
                                              VALUES (?, ?, ?, ?, ?, ?, datetime('now'))");
                        $stmt->bindValue(1, $username, SQLITE3_TEXT);
                        $stmt->bindValue(2, password_hash($password, PASSWORD_DEFAULT), SQLITE3_TEXT);
                        $stmt->bindValue(3, $email, SQLITE3_TEXT);
                        $stmt->bindValue(4, $full_name, SQLITE3_TEXT);
                        $stmt->bindValue(5, $new_role, SQLITE3_TEXT);
                        $stmt->bindValue(6, $status, SQLITE3_INTEGER);
                        $stmt->execute();
                        $user_id = (int)$db->lastInsertRowID();
                        $settings = $db->prepare('INSERT INTO user_settings (user_id) VALUES (?)');
                        $settings->bindValue(1, $user_id, SQLITE3_INTEGER);
                        $settings->execute();
                        $db->exec('COMMIT');
                    } catch (Exception $inner) {
                        $db->exec('ROLLBACK');
                        throw $inner;
                    }
                    logSecurityEventToDB($db, $admin_create ? 'USER_CREATED_BY_ADMIN' : 'USER_REGISTERED',
                        $admin_create ? (int)$_SESSION['user_id'] : $user_id, 'New user: ' . $username . ' (' . $new_role . ')');

                    if ($admin_create) {
                        setFlash('success', t('User {user} created successfully.', ['user' => $username]));
                    } elseif ($status === 1) {
                        setFlash('success', t('Account created! You can log in immediately.'));
                    } else {
                        setFlash('success', t('Account created! Please wait for administrator approval.'));
                    }
                    header('Location: ' . $self_url . ($admin_create ? '&' : '?') . 'done=1');
                    exit;
                }
            } catch (Exception $e) {
                error_log('Registration error: ' . $e->getMessage());
                $error = t('System error occurred. Please try again.');
            }
        }
    }
}

// After a successful POST: the message of the redirect, shown once.
$success = isset($_GET['done']) ? popFlash('success') : '';
$pageConfig = ['i18n' => [
    'empty'    => t('Enter password'),
    'weak'     => t('Weak'),
    'fair'     => t('Fair'),
    'good'     => t('Good'),
    'strong'   => t('Strong'),
    'show'     => t('Show password'),
    'hide'     => t('Hide password'),
    'mismatch' => t('Passwords do not match!'),
]];
$roleLabels = [ROLE_USER => t('User'), ROLE_TECHNICIAN => t('Technician'), ROLE_ADMIN => t('Administrator')];
?>
<!DOCTYPE html>
<html lang="<?= e(currentLang()) ?>" dir="<?= e(langDir()) ?>">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title><?= $admin_create ? et('Create User') : et('Register') ?> - SubSignature</title>
<?= i18nHead() ?>
<script src="<?= e(assetUrl('js/theme.js')) ?>"></script>
<link rel="stylesheet" href="<?= e(assetUrl('css/theme.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/style.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/all.min.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/system.css')) ?>">
<?= csrfMeta() ?>
</head>
<body<?= $admin_create ? '' : ' class="register-body"' ?>>

<?php if ($admin_create): ?>
<?php include __DIR__ . '/includes/sidebar.php'; ?>
<main class="main-content">
    <header class="page-header">
        <h2><?= et('Create User') ?></h2>
        <p><?= et('Manually register a new user account.') ?></p>
    </header>
<?php endif; ?>

    <div class="<?= $admin_create ? 'card register-admin' : 'register-card' ?>">
        <?php if (!$admin_create): ?>
        <div class="register-brand">
            <img src="img/subsig.svg" alt="SubSignature" class="register-logo">
            <h2><?= et('Create Account') ?></h2>
            <p><?= et('Join SubSignature today') ?></p>
        </div>
        <?php endif; ?>

        <?php if ($success !== ''): ?>
            <?= alertBox('success', $success) ?>
            <div class="register-next">
                <?php if ($admin_create): ?>
                <a href="admin_users.php" class="btn btn-secondary"><?= et('Back to User List') ?></a>
                <a href="register.php?admin=1" class="btn btn-primary"><?= et('Create Another') ?></a>
                <?php else: ?>
                <a href="index.php" class="btn btn-primary btn-block"><?= et('Go to Login') ?></a>
                <?php endif; ?>
            </div>
        <?php else: ?>
            <?php if ($error !== ''): ?><?= alertBox('error', $error) ?><?php endif; ?>
            <div data-alert-host></div>

            <form method="POST" action="<?= e($self_url) ?>" id="regForm" autocomplete="off" data-unsaved-warning data-password-match="password confirm_password">
                <?= csrfField() ?>

                <?php if ($admin_create): ?>
                <div class="register-options">
                    <div class="form-group">
                        <label for="user_status"><?= et('Initial Account Status') ?></label>
                        <select name="user_status" id="user_status">
                            <option value="1"<?= $status === 1 ? ' selected' : '' ?>><?= et('Active (Can login immediately)') ?></option>
                            <option value="0"<?= $status === 0 ? ' selected' : '' ?>><?= et('Inactive (Requires activation)') ?></option>
                        </select>
                    </div>
                    <div class="form-group">
                        <label for="new_role"><?= et('Role') ?></label>
                        <select name="new_role" id="new_role">
                            <?php foreach ($roleLabels as $value => $label): ?>
                            <option value="<?= e($value) ?>"<?= $value === $new_role ? ' selected' : '' ?>><?= e($label) ?></option>
                            <?php endforeach; ?>
                        </select>
                        <span class="form-hint"><?= et('Technicians can use all tools and work with all signatures, but have no access to Users, System Configuration and System Logs.') ?></span>
                    </div>
                </div>
                <?php endif; ?>

                <div class="form-group">
                    <label for="username"><?= et('Username') ?></label>
                    <input type="text" id="username" name="username" required maxlength="64" value="<?= e($username) ?>"
                           placeholder="<?= et('johndoe') ?>" pattern="[A-Za-z0-9_.@\-]{3,64}" autocomplete="off" autocapitalize="off" spellcheck="false">
                    <span class="form-hint"><?= et('3-64 chars: letters, numbers, . _ - @') ?></span>
                </div>
                <div class="form-group">
                    <label for="email"><?= et('Email Address') ?></label>
                    <input type="email" id="email" name="email" maxlength="254" value="<?= e($email) ?>" placeholder="john@example.com">
                </div>
                <div class="form-group">
                    <label for="full_name"><?= et('Full Name') ?></label>
                    <input type="text" id="full_name" name="full_name" maxlength="100" value="<?= e($full_name) ?>" placeholder="<?= et('John Doe') ?>">
                </div>
                <div class="form-group">
                    <label for="password"><?= et('Password') ?></label>
                    <div class="password-field">
                        <input type="password" id="password" name="password" required maxlength="200" autocomplete="new-password"
                               placeholder="<?= et('Min. 8 chars') ?>" data-strength-meter="pwStrength">
                        <button type="button" class="toggle-password" data-toggle-password="password" aria-pressed="false"
                                aria-label="<?= et('Show password') ?>" title="<?= et('Show password') ?>"><i class="fas fa-eye" aria-hidden="true"></i></button>
                    </div>
                    <div id="pwStrength" class="strength" data-level="empty">
                        <div class="strength-meter"><div class="strength-fill"></div></div>
                        <div class="strength-text" id="strengthText" aria-live="polite"><?= et('Enter password') ?></div>
                    </div>
                </div>
                <div class="form-group">
                    <label for="confirm_password"><?= et('Confirm Password') ?></label>
                    <div class="password-field">
                        <input type="password" id="confirm_password" name="confirm_password" required maxlength="200" autocomplete="new-password"
                               placeholder="<?= et('Repeat password') ?>">
                        <button type="button" class="toggle-password" data-toggle-password="confirm_password" aria-pressed="false"
                                aria-label="<?= et('Show password') ?>" title="<?= et('Show password') ?>"><i class="fas fa-eye" aria-hidden="true"></i></button>
                    </div>
                </div>

                <button type="submit" class="btn btn-primary btn-block register-submit"><?= $admin_create ? et('Create User') : et('Register Account') ?></button>

                <?php if (!$admin_create): ?>
                <div class="auth-footer"><?= eth('Already have an account? {link}', ['link' => '<a href="index.php">' . et('Log In') . '</a>']) ?></div>
                <?php endif; ?>
            </form>
        <?php endif; ?>
    </div>

<?php if ($admin_create): ?>
</main>
<?php endif; ?>

<?= jsonDataBlock('passwordToolsConfig', $pageConfig) ?>
<script src="<?= e(assetUrl('js/alerts.js')) ?>"></script>
<script src="<?= e(assetUrl('js/password-tools.js')) ?>"></script>
</body>
</html>
