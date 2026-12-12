<?php
/**
 * backup_templates.php - ZIP download of all templates (and the default marker).
 *
 * Administrators and technicians only. The archive is built on POST + CSRF in
 * the private tmp directory and removed right after the download. Problems are
 * shown on the page (not as bare text). No inline script (CSP_STRICT_SCRIPTS):
 * the confirmation dialog uses js/dialogs.js.
 */
define('CSP_STRICT_SCRIPTS', true);
require_once 'includes/config.php';
require_once 'includes/template_admin.php';
requireStaff();

/** Files of the backup: signature templates, the mail wrapper and the default marker. */
function backupTemplateFiles(): array
{
    $names = listSignatureTemplates();
    foreach (['email_notification.html', 'default_config.txt'] as $extra) {
        if (is_file(TEMPLATES_DIR . '/' . $extra)) {
            $names[] = $extra;
        }
    }
    return array_values(array_filter($names, static function ($name) {
        $file = TEMPLATES_DIR . '/' . $name;
        return is_file($file) && is_readable($file) && isPathInside($file, TEMPLATES_DIR);
    }));
}

/** Shows a problem on the page instead of a bare error text. */
function backupFailed(string $text): void
{
    setFlash('error', $text);
    header('Location: backup_templates.php');
    exit;
}

// ---------------------------------------------------------------------
// DOWNLOAD (POST + CSRF)
// ---------------------------------------------------------------------
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    requireCsrf();
    ignore_user_abort(true);
    set_time_limit(300);

    $files = backupTemplateFiles();
    if (!$files) {
        backupFailed(t('No templates found to back up.'));
    }
    $zipPath = tempnam(TMP_DIR, 'tpl_backup_');
    if ($zipPath === false) {
        backupFailed(t('The backup could not be created. Check the permissions of the data directory.'));
    }
    $zip = new ZipArchive();
    if ($zip->open($zipPath, ZipArchive::CREATE | ZipArchive::OVERWRITE) !== true) {
        @unlink($zipPath);
        backupFailed(t('The backup could not be created. Check the permissions of the data directory.'));
    }
    foreach ($files as $name) {
        $zip->addFile((string)realpath(TEMPLATES_DIR . '/' . $name), $name);
    }
    $zip->close();

    while (ob_get_level()) {
        ob_end_clean();
    }
    logSecurityEventToDB($db, 'TEMPLATE_BACKUP', (int)$_SESSION['user_id'], 'Files: ' . count($files));
    header('Content-Type: application/zip');
    header('Content-Disposition: attachment; filename="subsignature_backup_' . date('Y-m-d_H-i-s') . '.zip"');
    header('Content-Length: ' . filesize($zipPath));
    header('X-Content-Type-Options: nosniff');
    readfile($zipPath);
    @unlink($zipPath);
    exit;
}

// ---------------------------------------------------------------------
// PAGE
// ---------------------------------------------------------------------
$count = count(listSignatureTemplates());
$error = popFlash('error');
?>
<!DOCTYPE html>
<html lang="<?= e(currentLang()) ?>" dir="<?= e(langDir()) ?>">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title><?= et('Backup') ?> - SubSignature</title>
<?= i18nHead() ?>
<script src="<?= e(assetUrl('js/theme.js')) ?>"></script>
<link rel="stylesheet" href="<?= e(assetUrl('css/theme.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/style.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/all.min.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/dialogs.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/design.css')) ?>">
</head>
<body>

<?php include __DIR__ . '/includes/sidebar.php'; ?>

<main class="main-content">
    <header class="page-header">
        <h2><?= et('Backup System') ?></h2>
        <p><?= et('Manage and secure your template data.') ?></p>
    </header>
    <?= subsigSectionTabs('templates') ?>

    <?= flashAlerts('', $error) ?>

    <div class="card backup-card">
        <div class="backup-hero">
            <div class="backup-icon-circle"><i class="fas fa-cube" aria-hidden="true"></i></div>
            <h3><?= et('Export Templates') ?></h3>
            <p><?= et('Create a secure ZIP archive of all HTML signature templates.') ?></p>
            <div class="backup-count"><i class="fas fa-file-code" aria-hidden="true"></i> <?= et('{count} Templates found', ['count' => $count]) ?></div>
            <button type="button" class="btn btn-primary btn-large backup-start" data-dialog-open="backupModal">
                <i class="fas fa-download" aria-hidden="true"></i> <?= et('Create Backup') ?>
            </button>
        </div>
        <div class="backup-note">
            <strong><i class="fas fa-info-circle" aria-hidden="true"></i> <?= et('Note:') ?></strong>
            <?= et('The backup includes all `.html` template files currently active in the system. User data or database entries are not included in this specific archive.') ?>
        </div>
    </div>
</main>

<div class="modal-overlay" id="backupModal" role="dialog" aria-modal="true" aria-labelledby="backupModalTitle" hidden>
    <div class="modal-box modal-box--center">
        <div class="modal-icon"><i class="fas fa-file-zipper" aria-hidden="true"></i></div>
        <h3 id="backupModalTitle"><?= et('Ready to download?') ?></h3>
        <p><?= eth('We are about to generate a ZIP file containing {count}.', ['count' => '<strong>' . e(t('{count} templates', ['count' => $count])) . '</strong>']) ?></p>
        <form method="POST" action="backup_templates.php" id="downloadForm">
            <?= csrfField() ?>
            <div class="modal-actions--grid">
                <button type="button" class="btn btn-danger" data-dialog-close><?= et('Cancel') ?></button>
                <button type="submit" class="btn btn-primary" data-dialog-focus><i class="fas fa-check" aria-hidden="true"></i> <?= et('Download') ?></button>
            </div>
        </form>
    </div>
</div>

<script src="<?= e(assetUrl('js/dialogs.js')) ?>"></script>
<script src="<?= e(assetUrl('js/backup.js')) ?>"></script>
</body>
</html>
