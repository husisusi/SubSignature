<?php
/**
 * admin_templates.php - signature templates: list, default, rename, delete, HTML import.
 *
 * Administrators and technicians only; every action is POST + CSRF and is
 * answered with a redirect (Post/Redirect/Get). Imported HTML passes the same
 * checks as the editor (templateContentError) and the sanitiser. The page
 * contains no inline script (CSP_STRICT_SCRIPTS): behaviour lives in
 * js/dialogs.js, js/upload-area.js and js/post-action.js.
 */
define('CSP_STRICT_SCRIPTS', true);
require_once 'includes/config.php';
require_once 'includes/template_admin.php';
requireStaff();

$admin_id = (int)$_SESSION['user_id'];
$current_default = getDefaultTemplateName();

/** Stores the message and returns to the list. */
function templatesRedirect(string $type, string $text): void
{
    if ($text !== '') {
        setFlash($type, $text);
    }
    header('Location: admin_templates.php');
    exit;
}

// ---------------------------------------------------------------------
// ACTIONS
// ---------------------------------------------------------------------
if (postBodyTooLarge()) {
    templatesRedirect('error', t('The upload is larger than this server accepts ({size}).', ['size' => formatBytes(iniSizeBytes('post_max_size'))]));
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    requireCsrf();
    $action = (string)($_POST['action'] ?? '');
    // Older forms sent the action as its own field.
    foreach (['set_default', 'import_templates', 'rename_template'] as $legacy) {
        if (isset($_POST[$legacy])) {
            $action = $legacy;
        }
    }

    switch ($action) {
        case 'set_default':
            $name = basename((string)($_POST['template_name'] ?? ''));
            if (!isValidTemplateName($name) || !is_file(TEMPLATES_DIR . '/' . $name)) {
                templatesRedirect('error', t('Template file not found.'));
            }
            if (!storeDefaultTemplate($name)) {
                templatesRedirect('error', t('Could not save setting. Check file permissions.'));
            }
            logSecurityEventToDB($db, 'TEMPLATE_DEFAULT_SET', $admin_id, $name);
            templatesRedirect('success', t('Default template updated to: {name}', ['name' => templateDisplayName($name)]));
            break;

        case 'import_templates':
            $imported = 0;
            $problems = [];
            $limit = uploadLimitBytes(TEMPLATE_MAX_BYTES);
            foreach (uploadedFileList('html_files', TEMPLATE_MAX_IMPORT_FILES) as $file) {
                $error = uploadErrorText($file, $limit);
                if ($error === '' && strtolower(pathinfo($file['name'], PATHINFO_EXTENSION)) !== 'html') {
                    $error = t('{file}: Only .html files allowed.', ['file' => $file['name']]);
                }
                $content = $error === '' ? (string)file_get_contents($file['tmp']) : '';
                if ($error === '' && ($contentError = templateContentError($content)) !== '') {
                    // Same wording as before for the most common refusal.
                    $error = strpos($content, '<?') !== false
                        ? t('{file}: Contains PHP/XML processing instructions (not allowed).', ['file' => $file['name']])
                        : $file['name'] . ': ' . $contentError;
                }
                $target = $error === '' ? templateFileNameFor($file['name']) : '';
                if ($error === '' && file_exists(TEMPLATES_DIR . '/' . $target)) {
                    $target = substr($target, 0, -5) . '_' . bin2hex(random_bytes(3)) . '.html'; // never overwrite
                }
                if ($error === '' && !isValidTemplateName($target)) {
                    $error = t('{file}: Invalid template name.', ['file' => $file['name']]);
                }
                if ($error === '' && file_put_contents(TEMPLATES_DIR . '/' . $target, sanitizeTemplateHtml($content), LOCK_EX) === false) {
                    $error = t('{file}: Failed to save file.', ['file' => $file['name']]);
                }
                if ($error !== '') {
                    $problems[] = $error;
                } else {
                    $imported++;
                }
            }
            if ($imported > 0) {
                logSecurityEventToDB($db, 'TEMPLATES_IMPORTED', $admin_id, 'Count: ' . $imported);
                setFlash('success', t('Successfully imported {count} template(s).', ['count' => $imported]));
            }
            templatesRedirect('error', implode("\n", $problems));
            break;

        case 'rename_template':
            $old = basename((string)($_POST['old_name'] ?? ''));
            $new = trim((string)($_POST['new_name'] ?? ''));
            if ($new === '') {
                templatesRedirect('error', t('New name is required!'));
            }
            if (!isValidTemplateName($new)) {
                templatesRedirect('error', t('Format must be: signature_name.html (letters, digits, underscore, hyphen)'));
            }
            if (!isValidTemplateName($old) || !is_file(TEMPLATES_DIR . '/' . $old)) {
                templatesRedirect('error', t('Original file not found!'));
            }
            if ($new === $old) {
                templatesRedirect('success', '');
            }
            if (file_exists(TEMPLATES_DIR . '/' . $new)) {
                templatesRedirect('error', t('Name already exists!'));
            }
            if (!rename(TEMPLATES_DIR . '/' . $old, TEMPLATES_DIR . '/' . $new)) {
                templatesRedirect('error', t('Error renaming file.'));
            }
            // Everything that names the template follows: default, signatures, LDAP import.
            if ($old === $current_default) {
                storeDefaultTemplate($new);
            }
            $st = $db->prepare("UPDATE user_signatures SET template = ?, updated_at = datetime('now') WHERE template = ?");
            $st->bindValue(1, $new, SQLITE3_TEXT);
            $st->bindValue(2, $old, SQLITE3_TEXT);
            $st->execute();
            if (getSetting($db, 'ldap_template', '') === $old) {
                setSetting($db, 'ldap_template', $new);
            }
            logSecurityEventToDB($db, 'TEMPLATE_RENAMED', $admin_id, $old . ' -> ' . $new);
            templatesRedirect('success', t('Template renamed successfully.'));
            break;

        case 'delete_template':
            $name = basename((string)($_POST['template'] ?? ''));
            if (!isValidTemplateName($name) || !is_file(TEMPLATES_DIR . '/' . $name)) {
                templatesRedirect('error', t('Template not found!'));
            }
            if ($name === $current_default) {
                templatesRedirect('error', t('Cannot delete the active default template! Please set another default first.'));
            }
            if (!unlink(TEMPLATES_DIR . '/' . $name)) {
                templatesRedirect('error', t('Error deleting file.'));
            }
            // Signatures that used it are shown with the default template from now on.
            if (getSetting($db, 'ldap_template', '') === $name) {
                setSetting($db, 'ldap_template', '');
            }
            logSecurityEventToDB($db, 'TEMPLATE_DELETED', $admin_id, $name);
            templatesRedirect('success', t('Template deleted successfully.'));
            break;
    }
    templatesRedirect('success', '');
}

// ---------------------------------------------------------------------
// LIST: default first, then by usage, then by name
// ---------------------------------------------------------------------
$usage = templateUsageCounts($db);
$templates = [];
foreach (listSignatureTemplates() as $file) {
    $templates[] = [
        'filename'   => $file,
        'name'       => templateDisplayName($file),
        'usage'      => $usage[$file] ?? 0,
        'is_default' => $file === $current_default,
    ];
}
usort($templates, static function ($a, $b) {
    return [$b['is_default'], $b['usage'], $a['filename']] <=> [$a['is_default'], $a['usage'], $b['filename']];
});

$message = popFlash('success');
$error = popFlash('error');
$pageConfig = ['i18n' => ['selected' => t('file(s) selected'), 'choose' => t('Click to select or drag & drop files')]];
?>
<!DOCTYPE html>
<html lang="<?= e(currentLang()) ?>" dir="<?= e(langDir()) ?>">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title><?= et('Template Management') ?> - SubSignature</title>
<?= i18nHead() ?>
<script src="<?= e(assetUrl('js/theme.js')) ?>"></script>
<link rel="stylesheet" href="<?= e(assetUrl('css/theme.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/style.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/all.min.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/dialogs.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/design.css')) ?>">
<?= csrfMeta() ?>
</head>
<body>

<?php include __DIR__ . '/includes/sidebar.php'; ?>

<main class="main-content">
    <header class="page-header">
        <h2><?= et('Template Management') ?></h2>
        <p><?= et('Manage, rename, import, and set default signature templates.') ?></p>
    </header>
    <?= subsigSectionTabs('templates') ?>

    <?= flashAlerts($message, $error) ?>

    <div class="stat-cards">
        <div class="card stat-card">
            <div class="stat-card-label"><?= et('Total Templates') ?></div>
            <div class="stat-card-value"><?= count($templates) ?></div>
        </div>
        <div class="card stat-card">
            <div class="stat-card-label"><?= et('Total Usage') ?></div>
            <div class="stat-card-value"><?= array_sum(array_column($templates, 'usage')) ?></div>
        </div>
    </div>

    <section class="card">
        <div class="card-header">
            <h3><i class="fas fa-list" aria-hidden="true"></i> <?= et('Installed Templates') ?></h3>
            <div class="header-actions">
                <button type="button" class="btn btn-sm btn-success" data-dialog-open="importModal"><i class="fas fa-file-import" aria-hidden="true"></i> <?= et('Import HTML') ?></button>
                <a href="template_editor.php" class="btn btn-sm btn-primary"><i class="fas fa-plus" aria-hidden="true"></i> <?= et('New') ?></a>
            </div>
        </div>

        <div class="table-scroll">
            <table class="data-table">
                <thead>
                    <tr>
                        <th class="col-star"><?= et('Def.') ?></th>
                        <th><?= et('Name') ?></th>
                        <th><?= et('Filename') ?></th>
                        <th><?= et('Usage') ?></th>
                        <th class="col-actions"><?= et('Actions') ?></th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($templates as $i => $tpl): ?>
                    <tr>
                        <td class="col-star">
                            <?php if ($tpl['is_default']): ?>
                            <button type="button" class="btn-star active" title="<?= et('Current Default') ?>" aria-label="<?= et('Current Default') ?>"><i class="fas fa-star" aria-hidden="true"></i></button>
                            <?php else: ?>
                            <button type="button" class="btn-star" data-post="admin_templates.php"
                                    data-params="<?= e(json_encode(['action' => 'set_default', 'template_name' => $tpl['filename']])) ?>"
                                    title="<?= et('Set as Default') ?>" aria-label="<?= et('Set as Default') ?>: <?= e($tpl['name']) ?>"><i class="far fa-star" aria-hidden="true"></i></button>
                            <?php endif; ?>
                        </td>
                        <td>
                            <strong><?= e($tpl['name']) ?></strong>
                            <?php if ($tpl['is_default']): ?><span class="template-badge badge-default"><?= et('Default') ?></span><?php endif; ?>
                        </td>
                        <td class="cell-muted"><code><?= e($tpl['filename']) ?></code></td>
                        <td>
                            <?php if ($tpl['usage'] > 0): ?>
                            <span class="template-badge badge-active"><?= et('{count} signatures', ['count' => $tpl['usage']]) ?></span>
                            <?php else: ?>
                            <span class="template-badge badge-unused"><?= et('Unused') ?></span>
                            <?php endif; ?>
                        </td>
                        <td class="col-actions">
                            <div class="row-actions">
                                <a href="template_editor.php?edit=<?= rawurlencode($tpl['filename']) ?>" class="btn btn-sm btn-primary" title="<?= et('Edit') ?>" aria-label="<?= et('Edit') ?>"><i class="fas fa-pen" aria-hidden="true"></i></a>
                                <a href="preview_template.php?template=<?= rawurlencode($tpl['filename']) ?>" target="_blank" rel="noopener" class="btn btn-sm btn-secondary" title="<?= et('Preview') ?>" aria-label="<?= et('Preview') ?>"><i class="fas fa-eye" aria-hidden="true"></i></a>
                                <button type="button" class="btn btn-sm btn-secondary" data-rename-toggle="rename-<?= $i ?>" aria-expanded="false" aria-controls="rename-<?= $i ?>" title="<?= et('Rename') ?>" aria-label="<?= et('Rename') ?>"><i class="fas fa-i-cursor" aria-hidden="true"></i></button>
                                <?php if (!$tpl['is_default']): ?>
                                <button type="button" class="btn btn-sm btn-danger" data-post="admin_templates.php"
                                        data-params="<?= e(json_encode(['action' => 'delete_template', 'template' => $tpl['filename']])) ?>"
                                        data-confirm="<?= $tpl['usage'] > 0 ? et('Really delete? {count} signatures use this template; they will be shown with the default template.', ['count' => $tpl['usage']]) : et('Really delete?') ?>"
                                        title="<?= et('Delete') ?>" aria-label="<?= et('Delete') ?>"><i class="fas fa-trash" aria-hidden="true"></i></button>
                                <?php else: ?>
                                <button type="button" class="btn btn-sm btn-secondary" disabled title="<?= et('Cannot delete the active default template! Please set another default first.') ?>"><i class="fas fa-trash" aria-hidden="true"></i></button>
                                <?php endif; ?>
                            </div>
                        </td>
                    </tr>
                    <tr id="rename-<?= $i ?>" class="rename-row" hidden>
                        <td colspan="5">
                            <form method="POST" action="admin_templates.php" class="inline-form">
                                <?= csrfField() ?>
                                <input type="hidden" name="action" value="rename_template">
                                <input type="hidden" name="old_name" value="<?= e($tpl['filename']) ?>">
                                <label for="new-name-<?= $i ?>"><?= et('Rename to:') ?></label>
                                <input type="text" id="new-name-<?= $i ?>" name="new_name" class="rename-input" value="<?= e($tpl['filename']) ?>" required maxlength="90">
                                <button type="submit" class="btn btn-sm btn-primary"><?= et('Save') ?></button>
                                <button type="button" class="btn btn-sm btn-secondary" data-rename-toggle="rename-<?= $i ?>"><?= et('Cancel') ?></button>
                            </form>
                        </td>
                    </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </section>
</main>

<div id="importModal" class="modal-overlay" role="dialog" aria-modal="true" aria-labelledby="importModalTitle" hidden>
    <div class="modal-box">
        <button type="button" class="modal-close" data-dialog-close aria-label="<?= et('Close') ?>">&times;</button>
        <div class="modal-header">
            <h3 id="importModalTitle"><i class="fas fa-cloud-upload-alt modal-title-icon" aria-hidden="true"></i> <?= et('Import Templates') ?></h3>
            <p class="modal-text"><?= eth('Upload new HTML templates. Only {ext} files allowed.', ['ext' => '<code>.html</code>']) ?></p>
        </div>
        <form method="POST" action="admin_templates.php" enctype="multipart/form-data">
            <?= csrfField() ?>
            <input type="hidden" name="action" value="import_templates">
            <div class="upload-area" data-upload-area>
                <input type="file" name="html_files[]" class="upload-input" accept=".html,text/html" multiple required>
                <i class="fas fa-file-code upload-area-icon" aria-hidden="true"></i>
                <div class="upload-area-text" id="uploadText"><?= et('Click to select or drag & drop files') ?></div>
                <div class="upload-area-hint"><?= eth('Files will be renamed to {pattern}', ['pattern' => '<code>signature_*.html</code>']) ?></div>
            </div>
            <div class="modal-actions">
                <button type="button" class="btn btn-secondary" data-dialog-close><?= et('Cancel') ?></button>
                <button type="submit" class="btn btn-primary"><?= et('Start Import') ?></button>
            </div>
        </form>
    </div>
</div>

<?= jsonDataBlock('uploadAreaConfig', $pageConfig) ?>
<script src="<?= e(assetUrl('js/post-action.js')) ?>"></script>
<script src="<?= e(assetUrl('js/dialogs.js')) ?>"></script>
<script src="<?= e(assetUrl('js/upload-area.js')) ?>"></script>
</body>
</html>
