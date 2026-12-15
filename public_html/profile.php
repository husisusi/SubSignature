<?php
/**
 * profile.php - My Profile: name and email address of the own account.
 * Administrators may open another account with ?user_id= (technicians and
 * users never: the attempt is logged and they get their own profile).
 *
 * Only name and address can change here (includes/account.php); user name,
 * role and status are never read from the form. POST + CSRF, answered with a
 * redirect. The page contains no inline script (CSP_STRICT_SCRIPTS).
 */
define('CSP_STRICT_SCRIPTS', true);
require_once 'includes/config.php';
require_once 'includes/account.php';
require_once 'includes/system_admin.php';
requireLogin();

$current_user_id = (int)$_SESSION['user_id'];
$target_user_id = $current_user_id;
$admin_mode = false;

if (isset($_GET['user_id'])) {
    $requested_id = (int)$_GET['user_id'];
    if ($requested_id !== $current_user_id) {
        if (!isAdmin()) {
            logSecurityEventToDB($db, 'UNAUTHORIZED_ACCESS', $current_user_id, 'Tried to access profile ID: ' . $requested_id);
            header('Location: profile.php');
            exit;
        }
        $target_user_id = $requested_id;
        $admin_mode = true;
    }
}
$self_url = $admin_mode ? 'profile.php?user_id=' . $target_user_id : 'profile.php';
// Own-address rule (2.1.1): users cannot change their own account address,
// because it is the only address they may use in signatures.
$emailLocked = !$admin_mode && !isStaff() && addressOwnOnly($db);

$user = accountLoad($db, $target_user_id);
if (!$user) {
    if ($admin_mode) {
        setFlash('error', t('User not found.'));
        header('Location: admin_users.php');
    } else {
        header('Location: logout.php');
    }
    exit;
}

// ---------------------------------------------------------------------
// ACTION
// ---------------------------------------------------------------------
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['update_profile'])) {
    requireCsrf();
    $full_name = cleanText($_POST['full_name'] ?? '', 100);
    $email = cleanText($_POST['email'] ?? '', 254);
    $problem = accountUpdateProfile($db, $target_user_id, $full_name, $email, !$emailLocked);
    if ($problem !== '') {
        setFlash('error', $problem);
    } elseif ($admin_mode) {
        logSecurityEventToDB($db, 'ADMIN_PROFILE_EDIT', $current_user_id, 'Target: ' . $user['username']);
        setFlash('success', t('User profile updated successfully (Admin Mode).'));
    } else {
        $_SESSION['full_name'] = $full_name;
        $_SESSION['email'] = accountEmail($db, $target_user_id);
        setFlash('success', t('Profile updated successfully!'));
    }
    header('Location: ' . $self_url);
    exit;
}

// ---------------------------------------------------------------------
// PAGE
// ---------------------------------------------------------------------
$message = popFlash('success');
$error = popFlash('error');
$initial = function_exists('mb_substr') ? mb_strtoupper(mb_substr((string)$user['username'], 0, 1)) : strtoupper(substr((string)$user['username'], 0, 1));
?>
<!DOCTYPE html>
<html lang="<?= e(currentLang()) ?>" dir="<?= e(langDir()) ?>">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title><?= $admin_mode ? et('Edit User') : et('My Profile') ?> - SubSignature</title>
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
        <?php if ($admin_mode): ?>
        <h2><?= et('Edit User: {user}', ['user' => $user['username']]) ?></h2>
        <p><?= et('Administrator Mode: Editing another user\'s profile.') ?></p>
        <?php else: ?>
        <h2><?= et('My Profile') ?></h2>
        <p><?= et('Manage your account settings and personal information.') ?></p>
        <?php endif; ?>
    </header>

    <?php if ($admin_mode): ?>
    <div class="admin-banner" role="note">
        <i class="fas fa-exclamation-triangle" aria-hidden="true"></i>
        <div>
            <strong><?= et('Admin Mode Active:') ?></strong>
            <?= eth('You are editing the profile of {user} (ID: {id}).', ['user' => '<u>' . e($user['username']) . '</u>', 'id' => (int)$target_user_id]) ?>
            <a href="admin_users.php" class="admin-banner-link"><?= et('Back to List') ?></a>
        </div>
    </div>
    <?php endif; ?>

    <div class="account-layout">
        <section class="card account-form-card">
            <h3 class="account-card-title"><i class="fas fa-user-edit" aria-hidden="true"></i> <?= et('Edit Details') ?></h3>

            <?= flashAlerts($message, $error) ?>

            <form method="POST" action="<?= e($self_url) ?>" data-unsaved-warning>
                <?= csrfField() ?>
                <input type="hidden" name="update_profile" value="1">

                <div class="form-group">
                    <label for="username"><?= et('Username') ?></label>
                    <input type="text" id="username" value="<?= e($user['username']) ?>" disabled class="input-readonly">
                    <span class="form-hint"><?= et('Username cannot be changed.') ?></span>
                </div>
                <div class="form-group">
                    <label for="full_name"><?= et('Full Name') ?></label>
                    <input type="text" id="full_name" name="full_name" maxlength="100" value="<?= e((string)($user['full_name'] ?? '')) ?>" placeholder="<?= et('e.g. John Doe') ?>" autocomplete="name">
                </div>
                <div class="form-group">
                    <label for="email"><?= et('Email Address') ?></label>
                    <input type="email" id="email" name="email" maxlength="254" value="<?= e((string)($user['email'] ?? '')) ?>" placeholder="john@example.com" autocomplete="email"<?= $emailLocked ? ' readonly class="input-readonly" aria-describedby="emailLockedHint"' : '' ?>>
                    <?php if ($emailLocked): ?>
                    <span class="form-hint" id="emailLockedHint"><?= et('Your email address is managed by an administrator. Signatures can only use this address.') ?></span>
                    <?php endif; ?>
                </div>
                <div class="form-group">
                    <label for="role_view"><?= et('Role') ?></label>
                    <input type="text" id="role_view" value="<?= eRoleLabel($user['role']) ?>" disabled class="input-readonly">
                </div>

                <div class="form-actions">
                    <button type="submit" class="btn btn-primary"><i class="fas fa-save" aria-hidden="true"></i> <?= et('Save Changes') ?></button>
                </div>
            </form>
        </section>

        <aside class="profile-card">
            <div class="profile-header">
                <div class="profile-avatar" aria-hidden="true"><?= e($initial) ?></div>
                <div class="profile-name"><?= e((string)($user['full_name'] ?: $user['username'])) ?></div>
                <div class="profile-role"><?= eRoleLabel($user['role']) ?></div>
            </div>
            <dl class="profile-stats">
                <div class="profile-stat">
                    <dt><i class="fas fa-calendar-alt" aria-hidden="true"></i> <?= et('Joined') ?></dt>
                    <dd><?= e(storedTime($user['created_at'], 'Y-m-d')) ?></dd>
                </div>
                <div class="profile-stat">
                    <dt><i class="fas fa-clock" aria-hidden="true"></i> <?= et('Last Login') ?></dt>
                    <dd><?= $user['last_login'] ? e(storedTime($user['last_login'])) : et('never') ?></dd>
                </div>
                <div class="profile-stat">
                    <dt><i class="fas fa-signature" aria-hidden="true"></i> <?= et('Signatures') ?></dt>
                    <dd><?= (int)$user['signatures'] ?></dd>
                </div>
            </dl>
            <div class="profile-actions">
                <?php if (!$admin_mode): ?>
                <a href="change_password.php" class="profile-action"><i class="fas fa-key" aria-hidden="true"></i> <?= et('Change Password') ?></a>
                <a href="csv_import.php" class="profile-action"><i class="fas fa-file-import" aria-hidden="true"></i> <?= et('Import Data') ?></a>
                <?php else: ?>
                <p class="profile-note"><?= et('To reset password, use the Admin User List.') ?></p>
                <?php endif; ?>
            </div>
        </aside>
    </div>
</main>
</body>
</html>
