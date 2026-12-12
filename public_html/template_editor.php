<?php
/**
 * template_editor.php - HTML editor for signature templates (administrators and technicians).
 *
 * Create a template or save an existing one (POST + CSRF). Content passes the
 * same checks as the HTML import (templateContentError) and the sanitiser, so
 * scripts, event handlers and javascript: URLs never reach a template file.
 *
 * The page contains no inline script: behaviour lives in js/template-editor.js,
 * settings and texts come as a JSON data block. The bundled code editor (Ace)
 * needs 'unsafe-eval', so this page - and only this one - allows eval
 * (CSP_ALLOW_EVAL); inline scripts stay forbidden (CSP_STRICT_SCRIPTS).
 */
define('CSP_ALLOW_EVAL', true);
define('CSP_STRICT_SCRIPTS', true);
require_once 'includes/config.php';
require_once 'includes/template_admin.php';
requireStaff();

$message = popFlash('success');
$error = popFlash('error');

// Starter content for a template that does not exist yet.
$starter = <<<'HTML'
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
</head>
<body>
<div style="font-family: Arial, sans-serif; padding: 10px;">
    <strong>{{NAME}}</strong> | {{ROLE}}<br>
    📧 {{EMAIL}} | 📞 {{PHONE}}<br>
    <hr style="border: 0; border-top: 1px solid #e2e8f0; margin: 10px 0;">
    <small style="color: #64748b;">Digital Signature</small>
</div>
</body>
</html>
HTML;

if (!is_dir(TEMPLATES_DIR)) {
    mkdir(TEMPLATES_DIR, 0755, true);
}

/** "signature_modern_blue.html" -> "Modern Blue" (shown in the name field). */
function editorNameFromFile(string $file): string
{
    return ucwords(str_replace('_', ' ', str_replace(['signature_', '.html'], '', $file)));
}

// Which file is open: the default template, unless ?edit= names another one.
$current_file = is_file(TEMPLATES_DIR . '/' . getDefaultTemplateName()) ? getDefaultTemplateName() : '';
$current_name = '';
$current_content = $starter;
$saveFailed = false;

// ---------------------------------------------------------------------
// SAVE (POST + CSRF)
// ---------------------------------------------------------------------
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    requireCsrf();
    $error = '';
    $name = cleanText($_POST['template_name'] ?? '', 80);
    $content = is_string($_POST['template_content'] ?? null) ? $_POST['template_content'] : '';
    $action = (string)($_POST['action'] ?? '');

    // A failed save keeps what was entered in the form.
    $current_name = $name;
    $current_content = $content;

    if ($name === '') {
        $error = t('Template name is required!');
    } elseif (($contentError = templateContentError($content)) !== '') {
        $error = $contentError;
    } elseif ($action === 'save_new') {
        $file = templateFileNameFor($name);
        if (!isValidTemplateName($file)) {
            $error = t('Invalid template name.');
        } elseif (file_exists(TEMPLATES_DIR . '/' . $file)) {
            $error = t('Template with this name already exists!');
        } elseif (file_put_contents(TEMPLATES_DIR . '/' . $file, sanitizeTemplateHtml($content), LOCK_EX) === false) {
            $error = t('Could not write file. Check permissions.');
        } else {
            logSecurityEventToDB($db, 'TEMPLATE_CREATED', (int)$_SESSION['user_id'], $file);
            $message = t('Template created: {name}', ['name' => $file]);
            $current_file = $file;
        }
    } elseif ($action === 'save_existing') {
        $file = basename((string)($_POST['existing_file'] ?? ''));
        $path = TEMPLATES_DIR . '/' . $file;
        if ($file === '') {
            $error = t('No template selected for update!');
        } elseif (!isEditableTemplateName($file) || !is_file($path) || !isPathInside($path, TEMPLATES_DIR)) {
            $error = t('Security Error: Invalid file path.');
        } elseif (file_put_contents($path, sanitizeTemplateHtml($content), LOCK_EX) === false) {
            $error = t('Could not write file. Check permissions.');
        } else {
            logSecurityEventToDB($db, 'TEMPLATE_UPDATED', (int)$_SESSION['user_id'], $file);
            $message = t('Template updated: {name}', ['name' => $file]);
            $current_file = $file;
        }
    }
    $saveFailed = $error !== '';
} elseif (isset($_GET['edit'])) {
    // ?edit=signature_name.html opens that template.
    $requested = basename(is_string($_GET['edit']) ? $_GET['edit'] : '');
    if (isEditableTemplateName($requested) && is_file(TEMPLATES_DIR . '/' . $requested)) {
        $current_file = $requested;
    } else {
        $error = t('Template not found or invalid filename.');
        $current_file = '';
    }
}

// The open file's content - not after a failed save (the entered text stays).
if ($current_file !== '' && !$saveFailed && is_file(TEMPLATES_DIR . '/' . $current_file)) {
    $current_content = (string)file_get_contents(TEMPLATES_DIR . '/' . $current_file);
    $current_name = editorNameFromFile($current_file);
}

// Templates of the drop-down (plus the wrapper of notification mails).
$files = listSignatureTemplates();
if (is_file(TEMPLATES_DIR . '/email_notification.html')) {
    $files[] = 'email_notification.html';
}

// Settings and texts of js/template-editor.js (JSON data block, never executed).
$pageConfig = [
    'company'    => companyFields(),
    'customLabel' => customFieldLabel(),
    'saveFailed' => $saveFailed,
    // Editor UI language (Jodit falls back to English if it has no pack).
    'language'   => ['zh' => 'zh_cn', 'pt' => 'pt_br'][currentLang()] ?? currentLang(),
    // Everything is loaded from this server, never from a CDN.
    'aceUrl'     => assetUrl('js/ace/ace.js'),
    'starter'    => "<!DOCTYPE html>\n<html>\n<head><meta charset=\"UTF-8\"></head>\n<body>\n<div style=\"font-family: Arial;\">\n{{NAME}} | {{ROLE}}\n</div>\n</body>\n</html>",
    'i18n' => [
        'discard'      => t('You have unsaved changes. Discard them and load another template?'),
        'loadFailed'   => t('Failed to load'),
        'loadError'    => t('Error loading template: {error}'),
        'clearAll'     => t('Clear all content?'),
        'nameRequired' => t('Template Name is required'),
        'rules' => [
            'no_selection'       => t('Select the label and the placeholder in the editor first (or click into the line).'),
            'crosses_formatting' => t('The selection starts or ends inside formatted text. Select the whole line, or use "Whole line / table row".'),
            'no_block'           => t('No line, paragraph or table row found at the cursor.'),
            'other_fields'       => t('This line also contains other fields - they would disappear too. Select only the part to hide and use "Selected text".'),
            'no_rule'            => t('There is no line rule at the cursor. Text markers like {{#PHONE}} can be deleted like normal text.'),
            'done'               => t('Rule added. Check the preview with "Optional fields empty".'),
            'removed'            => t('Rule removed.'),
            'warn'               => t('{field} is shown without a "hide when empty" rule - if a signature has no value here, the text next to it stays.'),
            'fix'                => t('Add rule'),
        ],
    ],
];

// Placeholder buttons: [text inserted, label, tooltip]
$company = t('Company-wide value (System Configuration)');
$digits = t('Digits only, for tel: links');
$placeholders = [
    ['{{NAME}}', '{{NAME}}', ''], ['{{ROLE}}', '{{ROLE}}', ''], ['{{EMAIL}}', '{{EMAIL}}', ''], ['{{PHONE}}', '{{PHONE}}', ''],
    ['{{PHONE_CLEAN}}', '{{PHONE_CLEAN}}', $digits],
    ['{{MOBILE}}', '{{MOBILE}}', t('Optional field')],
    ['{{MOBILE_CLEAN}}', '{{MOBILE_CLEAN}}', $digits],
    ['{{CUSTOM}}', '{{CUSTOM}}', t('Optional field') . ': ' . customFieldLabel()],
    ['{{#MOBILE}}Mobile: {{MOBILE}}<br>{{/MOBILE}}', '{{#MOBILE}}…{{/MOBILE}}', t('Optional line: only shown when the signature has a mobile number')],
    ['{{#CUSTOM}}{{CUSTOM}}<br>{{/CUSTOM}}', '{{#CUSTOM}}…{{/CUSTOM}}', t('Optional line: only shown when the field is filled in')],
    ['{{COMPANY}}', '{{COMPANY}}', $company], ['{{WEBSITE}}', '{{WEBSITE}}', $company],
    ['{{ADDRESS}}', '{{ADDRESS}}', $company], ['{{DISCLAIMER}}', '{{DISCLAIMER}}', $company],
];
?>
<!DOCTYPE html>
<html lang="<?= e(currentLang()) ?>" dir="<?= e(langDir()) ?>">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title><?= et('Template Editor') ?> - SubSignature</title>
<?= i18nHead() ?>
<script src="<?= e(assetUrl('js/theme.js')) ?>"></script>
<link rel="stylesheet" href="<?= e(assetUrl('css/theme.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/style.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/all.min.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('js/jodit/jodit.min.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/design.css')) ?>">
</head>
<body>

<?php include __DIR__ . '/includes/sidebar.php'; ?>

<main class="main-content">
    <header class="page-header">
        <h2><?= et('Template Editor') ?></h2>
        <p><?= et('Design and manage HTML email signature templates.') ?></p>
    </header>
    <?= subsigSectionTabs('templates') ?>

    <?= flashAlerts($message, $error) ?>

    <section class="card">
        <form method="POST" action="template_editor.php" id="editorForm">
            <?= csrfField() ?>

            <div class="editor-toolbar-grid">
                <div class="form-group">
                    <label for="template_selector" class="toolbar-label"><i class="fas fa-folder-open" aria-hidden="true"></i> <?= et('Load Existing') ?></label>
                    <select id="template_selector" class="toolbar-field">
                        <option value=""><?= et('-- Create New Template --') ?></option>
                        <?php foreach ($files as $file): ?>
                        <option value="<?= e($file) ?>"<?= $file === $current_file ? ' selected' : '' ?>><?= e($file === 'email_notification.html' ? t('Notification mail wrapper') : templateDisplayName($file)) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>

                <div class="form-group">
                    <label for="template_name" class="toolbar-label"><i class="fas fa-tag" aria-hidden="true"></i> <?= et('Template Name') ?></label>
                    <input type="text" id="template_name" name="template_name" class="toolbar-field toolbar-field--name"
                           value="<?= e($current_name) ?>" placeholder="<?= et('e.g. Modern Blue') ?>" required maxlength="80">
                </div>

                <div class="toolbar-buttons">
                    <button type="submit" name="action" value="save_new" class="btn btn-primary" id="saveNewBtn" title="<?= et('Create as new file') ?>"><i class="fas fa-plus" aria-hidden="true"></i> <?= et('Create') ?></button>
                    <button type="submit" name="action" value="save_existing" class="btn btn-success" id="saveExistingBtn"<?= $current_file === '' ? ' disabled' : '' ?> title="<?= et('Overwrite existing file') ?> (Ctrl+S)"><i class="fas fa-save" aria-hidden="true"></i> <?= et('Save') ?></button>
                </div>
                <div class="unsaved-badge" id="unsavedBadge" role="status" aria-live="polite" hidden><i class="fas fa-circle" aria-hidden="true"></i> <?= et('Unsaved changes') ?></div>
            </div>

            <div class="form-group">
                <label class="tool-label"><i class="fas fa-magic" aria-hidden="true"></i> <?= et('Insert Dynamic Variable:') ?></label>
                <div class="placeholders">
                    <?php foreach ($placeholders as [$insert, $label, $title]): ?>
                    <button type="button" class="placeholder-btn" data-insert="<?= e($insert) ?>"<?= $title !== '' ? ' title="' . e($title) . '"' : '' ?>><?= e($label) ?></button>
                    <?php endforeach; ?>
                    <span class="placeholder-sep" aria-hidden="true"></span>
                    <button type="button" class="placeholder-btn" data-insert="&lt;br&gt;">&lt;br&gt;</button>
                    <button type="button" class="placeholder-btn" data-insert="&lt;hr&gt;">&lt;hr&gt;</button>
                </div>
            </div>

            <div class="form-group">
                <label for="hideField" class="tool-label"><i class="fas fa-eye-slash" aria-hidden="true"></i> <?= et('Hide when empty:') ?></label>
                <div class="hide-tool">
                    <select id="hideField">
                        <?php foreach (['ROLE', 'PHONE', 'MOBILE', 'CUSTOM', 'WEBSITE', 'ADDRESS', 'DISCLAIMER', 'COMPANY'] as $key): ?>
                        <option value="<?= $key ?>"<?= $key === 'PHONE' ? ' selected' : '' ?>>{{<?= $key ?>}}</option>
                        <?php endforeach; ?>
                    </select>
                    <button type="button" class="placeholder-btn" data-hide-rule="selection" title="<?= et('Select the label and the placeholder first, e.g. "Tel: {{PHONE}}".') ?>"><i class="fas fa-i-cursor" aria-hidden="true"></i> <?= et('Selected text') ?></button>
                    <button type="button" class="placeholder-btn" data-hide-rule="block" title="<?= et('Click into the line first. The whole table row, paragraph or list item is hidden.') ?>"><i class="fas fa-grip-lines" aria-hidden="true"></i> <?= et('Whole line / table row') ?></button>
                    <button type="button" class="placeholder-btn" data-hide-rule="remove"><i class="fas fa-eraser" aria-hidden="true"></i> <?= et('Remove line rule') ?></button>
                    <span class="hint"><?= et('Choose the field, then select its label and placeholder (or click into its line) and press a button. Without a value, the marked part disappears from the signature - label and line break included.') ?></span>
                </div>
                <div id="templateCheck" class="template-check" hidden>
                    <strong><i class="fas fa-triangle-exclamation" aria-hidden="true"></i> <?= et('Template check') ?></strong>
                    <ul id="templateCheckList"></ul>
                </div>
            </div>

            <div class="form-group">
                <textarea id="template_content" name="template_content" class="fallback-editor" aria-label="<?= et('Template') ?>"><?= e($current_content) ?></textarea>
                <div id="editor_warning" class="editor-warning" hidden><?= et('Jodit Editor could not load.') ?></div>
            </div>

            <div class="form-actions editor-footer">
                <div>
                    <button type="button" class="btn btn-sm btn-danger btn-quiet btn-quiet--danger" id="btnClearEditor"><i class="fas fa-trash-alt" aria-hidden="true"></i> <?= et('Clear All') ?></button>
                    <button type="button" class="btn btn-sm btn-secondary btn-quiet" id="btnResetEditor"><i class="fas fa-undo" aria-hidden="true"></i> <?= et('Reset Default') ?></button>
                </div>
                <input type="hidden" id="existing_file" name="existing_file" value="<?= e($current_file) ?>">
            </div>
        </form>
    </section>

    <section class="card">
        <div class="card-header">
            <h3><i class="fas fa-eye" aria-hidden="true"></i> <?= et('Live Preview') ?></h3>
            <div class="preview-controls">
                <label class="preview-toggle"><input type="checkbox" id="previewEmpty"> <?= et('Optional fields empty') ?></label>
                <button type="button" class="btn btn-sm btn-secondary" id="btnRefreshPreview"><i class="fas fa-sync-alt" aria-hidden="true"></i> <?= et('Refresh') ?></button>
            </div>
        </div>
        <div class="preview-wrapper"><div id="live_preview" aria-live="polite"></div></div>
    </section>
</main>

<?= jsonDataBlock('templateEditorConfig', $pageConfig) ?>
<script src="<?= e(assetUrl('js/alerts.js')) ?>"></script>
<script src="<?= e(assetUrl('js/jodit/jodit.min.js')) ?>"></script>
<script src="<?= e(assetUrl('js/ace/ace.js')) ?>"></script>
<script src="<?= e(assetUrl('js/safe-html.js')) ?>"></script>
<script src="<?= e(assetUrl('js/template-rules.js')) ?>"></script>
<script src="<?= e(assetUrl('js/template-editor.js')) ?>"></script>
</body>
</html>
