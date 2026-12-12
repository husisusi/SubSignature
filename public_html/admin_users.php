<?php
/**
 * admin_users.php - user management. Administrators only: a technician must
 * never be able to create users, change roles or passwords, or (de)activate
 * and delete accounts.
 *
 * Every action is POST + CSRF and is answered with a redirect; the rules live
 * in systemUserAction() (includes/system_admin.php). The page contains no
 * inline script (CSP_STRICT_SCRIPTS); names are only ever data.
 */
define('CSP_STRICT_SCRIPTS', true);
require_once 'includes/config.php';
require_once 'includes/system_admin.php';
requireAdmin();

$self_id = (int)$_SESSION['user_id'];

// ---------------------------------------------------------------------
// ACTIONS
// ---------------------------------------------------------------------
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    requireCsrf();
    [$type, $text] = systemUserAction($db, $self_id, (string)($_POST['action'] ?? ''), (int)($_POST['user_id'] ?? 0), $_POST);
    if ($type !== '') {
        setFlash($type, $text);
    }
    header('Location: admin_users.php');
    exit;
}

// ---------------------------------------------------------------------
// PAGE
// ---------------------------------------------------------------------
$message = popFlash('success');
$error = popFlash('error');
$users = systemUserList($db);
$stats = systemUserStats($users);
$roleLabels = [ROLE_USER => t('User'), ROLE_TECHNICIAN => t('Technician'), ROLE_ADMIN => t('Administrator')];
$tiles = [
    ['label' => t('Total Users'), 'value' => $stats['total'], 'icon' => 'fa-users', 'tone' => 'primary'],
    ['label' => t('Active Users'), 'value' => $stats['active'], 'icon' => 'fa-check-circle', 'tone' => 'success'],
    ['label' => t('Administrators'), 'value' => $stats['admins'], 'icon' => 'fa-crown', 'tone' => 'primary'],
    ['label' => t('Technicians'), 'value' => $stats['technicians'], 'icon' => 'fa-screwdriver-wrench', 'tone' => 'warning'],
    ['label' => t('Inactive'), 'value' => $stats['inactive'], 'icon' => 'fa-user-slash', 'tone' => 'muted'],
];
?>
<!DOCTYPE html>
<html lang="<?= e(currentLang()) ?>" dir="<?= e(langDir()) ?>">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title><?= et('User Management') ?> - SubSignature</title>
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
    <header class="page-header page-header--actions">
        <div>
            <h2><?= et('User Management') ?></h2>
            <p><?= et('Manage system access and roles.') ?></p>
        </div>
        <a href="register.php?admin=1" class="btn btn-primary"><i class="fas fa-user-plus" aria-hidden="true"></i> <?= et('Create New User') ?></a>
    </header>

    <?= flashAlerts($message, $error) ?>

    <div class="stat-tiles">
        <?php foreach ($tiles as $tile): ?>
        <div class="stat-card stat-card--<?= e($tile['tone']) ?>">
            <div class="stat-body">
                <span class="stat-label"><?= e($tile['label']) ?></span>
                <span class="stat-value"><?= (int)$tile['value'] ?></span>
            </div>
            <i class="fas <?= e($tile['icon']) ?> stat-icon" aria-hidden="true"></i>
        </div>
        <?php endforeach; ?>
    </div>

    <section class="card card--flush">
        <div class="table-scroll">
            <table class="sys-table users-table">
                <thead>
                    <tr>
                        <th class="col-id">ID</th>
                        <th><?= et('Username') ?></th>
                        <th><?= et('Full Name') ?></th>
                        <th><?= et('Role') ?></th>
                        <th><?= et('Status') ?></th>
                        <th><?= et('Created At') ?></th>
                        <th><?= et('Last Login') ?></th>
                        <th class="col-actions"><?= et('Actions') ?></th>
                    </tr>
                </thead>
                <tbody>
                <?php foreach ($users as $u):
                    $isSelf = $u['id'] === $self_id;
                    $role = isValidRole($u['role']) ? $u['role'] : ROLE_USER; ?>
                    <tr>
                        <td class="cell-muted">#<?= $u['id'] ?></td>
                        <td>
                            <a href="<?= $isSelf ? 'profile.php' : 'profile.php?user_id=' . $u['id'] ?>" class="username-link" title="<?= et('Edit Profile') ?>"><span class="username"><?= e($u['username']) ?></span><i class="fas fa-pen" aria-hidden="true"></i></a>
                            <?php if ($isSelf): ?><span class="tag-self"><?= et('You') ?></span><?php endif; ?>
                            <?php if ($u['auth_source'] === 'ldap'): ?><span class="role-badge role-badge--user" title="<?= et('Imported from LDAP / Active Directory') ?>">LDAP</span><?php endif; ?>
                            <span class="cell-sub"><?= e($u['email'] !== '' && $u['email'] !== null ? $u['email'] : t('No email')) ?></span>
                        </td>
                        <td><?= e($u['full_name'] !== '' && $u['full_name'] !== null ? $u['full_name'] : '-') ?></td>
                        <td>
                            <?php if ($role === ROLE_ADMIN): ?>
                            <span class="role-badge role-badge--admin"><i class="fas fa-crown" aria-hidden="true"></i> <?= et('Admin') ?></span>
                            <?php elseif ($role === ROLE_TECHNICIAN): ?>
                            <span class="role-badge role-badge--tech"><i class="fas fa-screwdriver-wrench" aria-hidden="true"></i> <?= et('Technician') ?></span>
                            <?php else: ?>
                            <span class="role-badge role-badge--user"><?= et('User') ?></span>
                            <?php endif; ?>
                        </td>
                        <td><span class="status <?= $u['is_active'] ? 'status--on' : 'status--off' ?>"><?= $u['is_active'] ? et('Active') : et('Inactive') ?></span></td>
                        <td class="cell-date"><?= e(storedTime($u['created_at'], 'Y-m-d')) ?></td>
                        <td class="cell-date"><?= $u['last_login'] ? e(storedTime($u['last_login'])) : et('never') ?></td>
                        <td class="col-actions">
                            <div class="row-actions">
                            <?php if ($isSelf): ?>
                                <a href="profile.php" class="btn-icon" title="<?= et('Edit My Profile') ?>" aria-label="<?= et('Edit My Profile') ?>"><i class="fas fa-user-edit" aria-hidden="true"></i></a>
                            <?php else: ?>
                                <button type="button" class="btn-icon btn-icon--warning" data-user-dialog="resetModal" data-dialog-open="resetModal"
                                        data-user-id="<?= $u['id'] ?>" data-user-name="<?= e($u['username']) ?>"
                                        title="<?= et('Reset Password') ?>" aria-label="<?= et('Reset Password') ?>"><i class="fas fa-key" aria-hidden="true"></i></button>
                                <?php if ($u['is_active']): ?>
                                <button type="button" class="btn-icon btn-icon--warning" data-post="admin_users.php"
                                        data-params="<?= e(json_encode(['action' => 'deactivate', 'user_id' => $u['id']])) ?>"
                                        data-confirm="<?= et('Deactivate user {user}? The account can no longer sign in.', ['user' => $u['username']]) ?>"
                                        title="<?= et('Deactivate') ?>" aria-label="<?= et('Deactivate') ?>"><i class="fas fa-user-slash" aria-hidden="true"></i></button>
                                <?php else: ?>
                                <button type="button" class="btn-icon btn-icon--success" data-post="admin_users.php"
                                        data-params="<?= e(json_encode(['action' => 'activate', 'user_id' => $u['id']])) ?>"
                                        data-confirm="<?= et('Activate user {user}?', ['user' => $u['username']]) ?>"
                                        title="<?= et('Activate') ?>" aria-label="<?= et('Activate') ?>"><i class="fas fa-user-check" aria-hidden="true"></i></button>
                                <?php endif; ?>
                                <button type="button" class="btn-icon" data-user-dialog="roleModal" data-dialog-open="roleModal"
                                        data-user-id="<?= $u['id'] ?>" data-user-name="<?= e($u['username']) ?>" data-user-role="<?= e($role) ?>"
                                        title="<?= et('Change role') ?>" aria-label="<?= et('Change role') ?>"><i class="fas fa-user-shield" aria-hidden="true"></i></button>
                                <button type="button" class="btn-icon btn-icon--danger" data-post="admin_users.php"
                                        data-params="<?= e(json_encode(['action' => 'delete', 'user_id' => $u['id']])) ?>"
                                        data-confirm="<?= et('Permanently delete user {user} and their {count} signature(s)?', ['user' => $u['username'], 'count' => $u['signatures']]) ?>"
                                        title="<?= et('Delete') ?>" aria-label="<?= et('Delete') ?>"><i class="fas fa-trash" aria-hidden="true"></i></button>
                            <?php endif; ?>
                            </div>
                        </td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </section>
</main>

<!-- New password: user name and id are filled in by js/users.js (textContent / value). -->
<div id="resetModal" class="modal-overlay" role="dialog" aria-modal="true" aria-labelledby="resetModalTitle" hidden>
    <div class="modal-box">
        <button type="button" class="modal-close" data-dialog-close aria-label="<?= et('Close') ?>">&times;</button>
        <div class="modal-header">
            <h3 id="resetModalTitle"><i class="fas fa-key modal-title-icon" aria-hidden="true"></i> <?= et('Reset Password') ?></h3>
            <p class="modal-text"><?= eth('Set a new password for user: {user}', ['user' => '<strong data-user-field="name"></strong>']) ?></p>
        </div>
        <form method="POST" action="admin_users.php">
            <?= csrfField() ?>
            <input type="hidden" name="action" value="reset_password">
            <input type="hidden" name="user_id" data-user-field="id">
            <div class="modal-field">
                <label class="form-label" for="new_password"><?= et('New Password') ?></label>
                <input type="text" id="new_password" name="new_password" class="form-input" required maxlength="200"
                       autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="<?= et('Enter new password...') ?>">
                <span class="form-hint"><?= et('Min. 8 characters, upper and lower case letters and a number') ?></span>
            </div>
            <div class="modal-actions">
                <button type="button" class="btn btn-secondary" data-dialog-close><?= et('Cancel') ?></button>
                <button type="submit" class="btn btn-primary"><?= et('Set Password') ?></button>
            </div>
        </form>
    </div>
</div>

<div id="roleModal" class="modal-overlay" role="dialog" aria-modal="true" aria-labelledby="roleModalTitle" hidden>
    <div class="modal-box">
        <button type="button" class="modal-close" data-dialog-close aria-label="<?= et('Close') ?>">&times;</button>
        <div class="modal-header">
            <h3 id="roleModalTitle"><i class="fas fa-user-shield modal-title-icon" aria-hidden="true"></i> <?= et('Change role') ?></h3>
            <p class="modal-text"><?= eth('Set the role for user: {user}', ['user' => '<strong data-user-field="name"></strong>']) ?></p>
        </div>
        <form method="POST" action="admin_users.php">
            <?= csrfField() ?>
            <input type="hidden" name="action" value="set_role">
            <input type="hidden" name="user_id" data-user-field="id">
            <div class="modal-field">
                <label class="form-label" for="role_select"><?= et('Role') ?></label>
                <select id="role_select" name="role" class="form-input" data-user-field="role">
                    <?php foreach ($roleLabels as $value => $label): ?>
                    <option value="<?= e($value) ?>"><?= e($label) ?></option>
                    <?php endforeach; ?>
                </select>
                <span class="form-hint"><?= et('Technicians can use all tools and work with all signatures, but have no access to Users, System Configuration and System Logs.') ?></span>
            </div>
            <div class="modal-actions">
                <button type="button" class="btn btn-secondary" data-dialog-close><?= et('Cancel') ?></button>
                <button type="submit" class="btn btn-primary"><?= et('Save') ?></button>
            </div>
        </form>
    </div>
</div>

<script src="<?= e(assetUrl('js/post-action.js')) ?>"></script>
<script src="<?= e(assetUrl('js/users.js')) ?>"></script>
<script src="<?= e(assetUrl('js/dialogs.js')) ?>"></script>
</body>
</html>
