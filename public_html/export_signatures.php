<?php
/**
 * export_signatures.php - CSV export (and the ZIP download) of signatures.
 *
 * Users export their own signatures; administrators and technicians may choose
 * any user (?view_user=ID). The page only reads data, so it answers GET only.
 * The CSV protects against spreadsheet formulas (csvSafeCell) and starts with
 * a UTF-8 BOM for spreadsheet programs. The page contains no inline script
 * (CSP_STRICT_SCRIPTS): behaviour lives in js/export.js.
 */
define('CSP_STRICT_SCRIPTS', true);
require_once 'includes/config.php';
requireLogin();

$user_id = (int)$_SESSION['user_id'];
$is_admin = isStaff(); // administrators and technicians may export any user

// Read-only page: requests of other kinds go back to the page itself.
if ($_SERVER['REQUEST_METHOD'] !== 'GET' && $_SERVER['REQUEST_METHOD'] !== 'HEAD') {
    header('Location: export_signatures.php', true, 303);
    exit;
}

/** Name and user name of a user, or null when the user does not exist. */
function exportUserInfo(SQLite3 $db, int $id): ?array
{
    $st = $db->prepare('SELECT username, full_name FROM users WHERE id = ?');
    $st->bindValue(1, $id, SQLITE3_INTEGER);
    $row = $st->execute()->fetchArray(SQLITE3_ASSOC);
    if (!$row) {
        return null;
    }
    $name = trim((string)$row['full_name']);
    return ['username' => (string)$row['username'], 'name' => $name !== '' ? $name : (string)$row['username']];
}

// Whose signatures: always the own ones for users; staff may choose.
$selected_user_id = $user_id;
if ($is_admin) {
    $requested = $_GET['user_id'] ?? ($_GET['view_user'] ?? null);
    if (is_string($requested) && preg_match('/^[1-9]\d{0,9}$/', $requested)) {
        $selected_user_id = (int)$requested;
    }
}
$selected = exportUserInfo($db, $selected_user_id);
if ($selected === null) {
    setFlash('error', t('User not found.'));
    header('Location: export_signatures.php');
    exit;
}
$ownData = $selected_user_id === $user_id;

// ---------------------------------------------------------------------
// CSV DOWNLOAD
// ---------------------------------------------------------------------
if (isset($_GET['export'])) {
    while (ob_get_level()) {
        ob_end_clean(); // nothing may precede the CSV data
    }
    $st = $db->prepare('SELECT name, role, email, phone, mobile, custom, is_active, template, created_at
                        FROM user_signatures WHERE user_id = ? ORDER BY created_at DESC, id DESC');
    $st->bindValue(1, $selected_user_id, SQLITE3_INTEGER);
    $res = $st->execute();

    $filename = 'signatures_' . safeFileNamePart($selected['name'], 'user') . '_' . date('Y-m-d') . '.csv';
    header('Content-Type: text/csv; charset=utf-8');
    header('Content-Disposition: attachment; filename="' . $filename . '"');
    header('X-Content-Type-Options: nosniff');

    $out = fopen('php://output', 'w');
    fwrite($out, "\xEF\xBB\xBF"); // UTF-8 BOM for spreadsheet programs
    // New columns are appended at the end, so tools that read the older layout keep working.
    fputcsv($out, ['Name', 'Role', 'Email', 'Phone', 'Template', 'Created Date', 'Mobile', 'Custom', 'Active'], ',', '"', '\\');
    while ($sig = $res->fetchArray(SQLITE3_ASSOC)) {
        // csvSafeCell() neutralises spreadsheet formulas (=, +, -, @ ...).
        fputcsv($out, [
            csvSafeCell($sig['name']),
            csvSafeCell($sig['role']),
            csvSafeCell($sig['email']),
            csvSafeCell($sig['phone']),
            csvSafeCell($sig['template']),
            date('Y-m-d H:i:s', strtotime((string)$sig['created_at']) ?: time()),
            csvSafeCell((string)($sig['mobile'] ?? '')),
            csvSafeCell((string)($sig['custom'] ?? '')),
            ((int)($sig['is_active'] ?? 1) !== 0) ? 'yes' : 'no',
        ], ',', '"', '\\');
    }
    fclose($out);
    exit;
}

// ---------------------------------------------------------------------
// PAGE: count and the five newest signatures
// ---------------------------------------------------------------------
$st = $db->prepare('SELECT COUNT(*) FROM user_signatures WHERE user_id = ?');
$st->bindValue(1, $selected_user_id, SQLITE3_INTEGER);
$total = (int)$st->execute()->fetchArray(SQLITE3_NUM)[0];

$recent = [];
$st = $db->prepare('SELECT name, role, email, phone, template, created_at FROM user_signatures
                    WHERE user_id = ? ORDER BY created_at DESC, id DESC LIMIT 5');
$st->bindValue(1, $selected_user_id, SQLITE3_INTEGER);
$res = $st->execute();
while ($row = $res->fetchArray(SQLITE3_ASSOC)) {
    $recent[] = $row;
}

$users = [];
if ($is_admin) {
    $res = $db->query('SELECT id, username, full_name FROM users WHERE is_active = 1 ORDER BY username');
    while ($row = $res->fetchArray(SQLITE3_ASSOC)) {
        $users[] = $row;
    }
}

$error = popFlash('error');
$pageConfig = ['i18n' => ['zip' => t('Generating ZIP Archive...')]];
?>
<!DOCTYPE html>
<html lang="<?= e(currentLang()) ?>" dir="<?= e(langDir()) ?>">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title><?= et('Export Signatures') ?> - SubSignature</title>
<?= i18nHead() ?>
<script src="<?= e(assetUrl('js/theme.js')) ?>"></script>
<link rel="stylesheet" href="<?= e(assetUrl('css/theme.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/style.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/all.min.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/transfer.css')) ?>">
</head>
<body>

<div class="loading-overlay" id="loadingOverlay" hidden>
    <div class="spinner"></div>
    <h3 id="loadingText" aria-live="polite"><?= et('Processing...') ?></h3>
</div>

<?php include __DIR__ . '/includes/sidebar.php'; ?>

<main class="main-content">
    <header class="page-header">
        <h2><?= et('Export Signatures') ?></h2>
        <p><?= et('Download your data as CSV or ZIP archives.') ?></p>
    </header>
    <?= subsigSectionTabs('transfer') ?>

    <?= flashAlerts('', $error) ?>

    <div class="user-header-card">
        <div class="user-info-large">
            <div class="user-avatar-large"><i class="fas fa-user" aria-hidden="true"></i></div>
            <div class="user-details">
                <h3><?= e($selected['name']) ?></h3>
                <span><?= e($selected['username']) ?></span>
            </div>
        </div>
        <div class="user-header-actions">
            <span class="signature-count-badge"><i class="fas fa-signature" aria-hidden="true"></i> <?= et('{count} Signatures', ['count' => $total]) ?></span>
            <?php if (!$ownData): ?>
            <a href="export_signatures.php" class="btn btn-sm btn-secondary btn-pill"><?= et('View My Data') ?></a>
            <?php endif; ?>
        </div>
    </div>

    <?php if (!$ownData): ?>
    <?= alertBoxHtml('warning', '<strong>' . et('Admin View:') . '</strong> ' . et("You are viewing another user's data. Exports will contain their signatures.")) ?>
    <?php endif; ?>

    <?php if ($is_admin && $users): ?>
    <section class="card">
        <div class="card-header">
            <h3><i class="fas fa-users-cog" aria-hidden="true"></i> <?= et('Select User to Manage') ?></h3>
        </div>
        <form method="GET" action="export_signatures.php" class="user-pick-form">
            <div class="form-group user-pick-field">
                <label for="view_user"><?= et('Choose User Account') ?></label>
                <select id="view_user" name="view_user" data-autosubmit>
                    <?php foreach ($users as $u): ?>
                    <option value="<?= (int)$u['id'] ?>"<?= (int)$u['id'] === $selected_user_id ? ' selected' : '' ?>><?= e($u['full_name'] ?: $u['username']) ?> (<?= e($u['username']) ?>)</option>
                    <?php endforeach; ?>
                </select>
            </div>
            <div class="form-group">
                <button type="submit" class="btn btn-primary btn-tall"><i class="fas fa-sync-alt" aria-hidden="true"></i> <?= et('Load User') ?></button>
            </div>
        </form>
    </section>
    <?php endif; ?>

    <?php if ($total > 0): ?>
    <div class="export-options">
        <div class="option-card">
            <i class="fas fa-file-csv option-icon option-icon--csv" aria-hidden="true"></i>
            <h4><?= et('Export CSV') ?></h4>
            <p class="option-text"><?= et('Download a spreadsheet with all signature data (Name, Role, Email, etc.).') ?></p>
            <a href="export_signatures.php?export=1&amp;user_id=<?= $selected_user_id ?>" class="btn btn-success btn-block">
                <i class="fas fa-download" aria-hidden="true"></i> <?= et('Download CSV') ?>
            </a>
        </div>

        <div class="option-card">
            <i class="fas fa-file-archive option-icon option-icon--zip" aria-hidden="true"></i>
            <h4><?= et('Download HTML (ZIP)') ?></h4>
            <p class="option-text"><?= et('Get all signatures as separate HTML files packed in a ZIP archive.') ?></p>
            <a href="download_all.php?user_id=<?= $selected_user_id ?>" class="btn btn-warning btn-block" data-zip-download>
                <i class="fas fa-file-zipper" aria-hidden="true"></i> <?= et('Download ZIP') ?>
            </a>
        </div>
    </div>

    <section class="card card--top">
        <div class="card-header">
            <h3><i class="fas fa-table" aria-hidden="true"></i> <?= et('Data Preview (Recent)') ?></h3>
        </div>
        <div class="table-container">
            <table class="preview-table preview-table--export">
                <thead>
                    <tr>
                        <th><?= et('Name') ?></th>
                        <th><?= et('Role') ?></th>
                        <th><?= et('Email') ?></th>
                        <th><?= et('Phone') ?></th>
                        <th><?= et('Template') ?></th>
                        <th><?= et('Date') ?></th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($recent as $sig): ?>
                    <tr>
                        <td><?= e($sig['name']) ?></td>
                        <td><?= e($sig['role']) ?></td>
                        <td><?= e($sig['email']) ?></td>
                        <td><?= e($sig['phone']) ?></td>
                        <td><span class="template-tag"><?= e($sig['template']) ?></span></td>
                        <td><?= e(date('M d, Y', strtotime((string)$sig['created_at']) ?: time())) ?></td>
                    </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <?php if ($total > 5): ?>
        <p class="more-note"><?= et('... and {count} more records available for export.', ['count' => $total - 5]) ?></p>
        <?php endif; ?>
    </section>

    <?php else: ?>
    <div class="card empty-card">
        <i class="fas fa-folder-open empty-card-icon" aria-hidden="true"></i>
        <h3><?= et('No signatures found') ?></h3>
        <p><?= et('This user hasn\'t generated any signatures yet.') ?></p>
        <?php if ($ownData): ?>
        <a href="generator.php" class="btn btn-primary"><?= et('Create Signature') ?></a>
        <?php endif; ?>
    </div>
    <?php endif; ?>
</main>

<?= jsonDataBlock('exportConfig', $pageConfig) ?>
<script src="<?= e(assetUrl('js/export.js')) ?>"></script>
</body>
</html>
