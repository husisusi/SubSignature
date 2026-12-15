<?php
/**
 * csv_import.php - CSV import: upload, preview, confirm.
 *
 * Request flow (every change is POST + CSRF):
 *   preview  checks the file and every row and keeps the result in the session
 *            (nothing is written); the page then shows the preview
 *   import   writes the valid rows of that preview - for the user, template and
 *            tag chosen at upload time - and shows the result (process_import.php)
 *   cancel   forgets the preview
 *
 * Users import for themselves; administrators and technicians for any active
 * user. The page contains no inline script (CSP_STRICT_SCRIPTS): behaviour lives
 * in js/csv-import.js and js/tag-picker.js.
 */
define('CSP_STRICT_SCRIPTS', true);
require_once 'includes/config.php';
require_once 'includes/tag_picker.php';
require_once 'includes/csv_import.php';
requireLogin();

$is_admin = isStaff(); // administrators and technicians may import for any user
$user_id = (int)$_SESSION['user_id'];

$error = popFlash('error');
$notice = '';
$noTag = ['id' => 0, 'new' => '', 'color' => 'blue', 'error' => ''];
$form = ['user_id' => $user_id, 'template' => getDefaultTemplateName(), 'tag' => $noTag];

// ---------------------------------------------------------------------
// ACTIONS
// ---------------------------------------------------------------------
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    requireCsrf();
    $action = (string)($_POST['action'] ?? 'preview');

    if ($action === 'cancel') {
        unset($_SESSION['csv_import']);
        header('Location: csv_import.php');
        exit;
    }

    if ($action === 'import') {
        // Imports exactly what was previewed: user, template and tag come from
        // the stored preview, not from the confirming request.
        $preview = $_SESSION['csv_import'] ?? null;
        if (!is_array($preview) || empty($preview['rows'])) {
            setFlash('error', t('No valid data to import.'));
            header('Location: csv_import.php');
            exit;
        }
        $target = (int)$preview['user_id'];
        if (!$is_admin && $target !== $user_id) {
            logSecurityEventToDB($db, 'IMPORT_DENIED', $user_id, 'Target user: ' . $target);
            unset($_SESSION['csv_import']);
            setFlash('error', t('Access Denied: You can only import for yourself.'));
            header('Location: csv_import.php');
            exit;
        }
        if (!importTargetActive($db, $target)) {
            setFlash('error', t('The selected user does not exist or is not active.'));
            header('Location: csv_import.php');
            exit;
        }
        if ((int)$preview['valid'] === 0) {
            setFlash('error', t('No valid data to import.'));
            header('Location: csv_import.php');
            exit;
        }

        $result = runCsvImport($db, $preview, $user_id, $is_admin);
        logAddressRule($db, $user_id, 'CSV import', $result['rule']);
        unset($_SESSION['csv_import']);
        logSecurityEventToDB($db, 'CSV_IMPORT', $user_id, 'Target user: ' . $target . ', imported: ' . $result['imported']
            . ', failed: ' . $result['failed'] . ($result['tag_id'] > 0 ? ', tag: ' . $result['tag_id'] : ''));

        // The result page reads this summary; a reload shows it again but never imports twice.
        $st = $db->prepare('SELECT username, full_name FROM users WHERE id = ?');
        $st->bindValue(1, $target, SQLITE3_INTEGER);
        $u = $st->execute()->fetchArray(SQLITE3_ASSOC) ?: [];
        $_SESSION['csv_import_result'] = [
            'imported' => $result['imported'],
            'failed'   => $result['failed'],
            'errors'   => array_slice($result['errors'], 0, 200),
            'total'    => (int)$preview['valid'],   // rows sent to the import (the valid ones)
            'user'     => trim((string)($u['full_name'] ?? '')) !== '' ? (string)$u['full_name'] : (string)($u['username'] ?? ''),
            'template' => templateDisplayName((string)$preview['template']),
            'tag'      => importTagName($db, (int)$result['tag_id']),
            'address'  => addressRuleMessage($result['rule']),   // duplicate rule (2.1.1)
            'time'     => time(),
        ];
        header('Location: process_import.php');
        exit;
    }

    // ---- preview: check the target, the tag choice, the file and every row.
    // A new upload replaces the previous preview, also when it fails.
    unset($_SESSION['csv_import']);
    $target = (int)($_POST['user_id'] ?? $user_id);
    $form = [
        'user_id'  => $target,
        'template' => resolveTemplateName($_POST['template'] ?? ''),
        'tag'      => resolveImportTagChoice($db, $_POST),
    ];
    if (!$is_admin && $target !== $user_id) {
        $error = t('Access Denied: You can only import for yourself.');
    } elseif (!importTargetActive($db, $target)) {
        $error = t('The selected user does not exist or is not active.');
    } elseif ($form['tag']['error'] !== '') {
        $error = $form['tag']['error'];
    } elseif (($error = csvUploadError($_FILES['csv_file'] ?? null)) === '') {
        $parsed = parseSignatureCsv((string)$_FILES['csv_file']['tmp_name']);
        if ($parsed['error'] !== '') {
            $error = $parsed['error'];
        } else {
            $parsed = csvCheckAddresses($db, $parsed, $user_id, $is_admin);
            $_SESSION['csv_import'] = [
                'rows'     => $parsed['rows'],
                'valid'    => $parsed['valid'],
                'notice'   => $parsed['notice'],
                'user_id'  => $target,
                'template' => $form['template'],
                'tag'      => $form['tag'],
            ];
            // Show the preview with a normal GET, so a reload never sends the file again.
            header('Location: csv_import.php');
            exit;
        }
    }
}

// ---------------------------------------------------------------------
// PREVIEW (from the session) AND FORM DATA
// ---------------------------------------------------------------------
$preview = $_SESSION['csv_import'] ?? null;
if (!is_array($preview) || !isset($preview['rows'])) {
    $preview = null;
} elseif ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    $form = ['user_id' => (int)$preview['user_id'], 'template' => (string)$preview['template'], 'tag' => (array)$preview['tag'] + $noTag];
    $notice = (string)($preview['notice'] ?? '');
}
$totalRows = $preview ? count($preview['rows']) : 0;
$validRows = $preview ? (int)$preview['valid'] : 0;
$previewTag = '';
if ($preview) {
    $tagChoice = (array)$preview['tag'] + $noTag;
    $previewTag = $tagChoice['new'] !== '' ? (string)$tagChoice['new'] : importTagName($db, (int)$tagChoice['id']);
}

$users = [];
if ($is_admin) {
    $res = $db->query('SELECT id, username, full_name FROM users WHERE is_active = 1 ORDER BY username');
    while ($row = $res->fetchArray(SQLITE3_ASSOC)) {
        $users[] = $row;
    }
}
$templates = listSignatureTemplates();

// Texts for js/csv-import.js (JSON data block, never executed).
[$requiredColumns, $optionalColumns] = csvImportColumns();
$guide = t('CSV REQUIREMENTS:

1. Required Headers:
   name, role, email, phone

2. Format:
   - Comma separated values
   - UTF-8 Encoding

Example:
name,role,email,phone
John Doe,Manager,john@test.com,+123456789') . "\n\n" . t('Optional headers: mobile, custom');
$madeOptional = array_values(array_intersect(['role', 'phone'], $optionalColumns));
if ($madeOptional) {
    $guide .= "\n" . t('In this installation these columns are optional too: {columns}', ['columns' => implode(', ', $madeOptional)]);
}
$pageConfig = [
    'maxBytes' => CSV_MAX_FILE_BYTES,
    'i18n' => [
        'tooLarge'   => t('File is too large! Maximum allowed is 2MB.'),
        'guide'      => $guide,
        'processing' => t('Processing...'),
    ],
];
?>
<!DOCTYPE html>
<html lang="<?= e(currentLang()) ?>" dir="<?= e(langDir()) ?>">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title><?= et('CSV Import') ?> - SubSignature</title>
<?= i18nHead() ?>
<script src="<?= e(assetUrl('js/theme.js')) ?>"></script>
<link rel="stylesheet" href="<?= e(assetUrl('css/theme.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/style.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/all.min.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/transfer.css')) ?>">
<?= csrfMeta() ?>
</head>
<body>

<?php include __DIR__ . '/includes/sidebar.php'; ?>

<main class="main-content">
    <header class="page-header">
        <h2><?= et('Batch Import') ?></h2>
        <p><?= et('Upload a CSV file to generate multiple signatures at once.') ?></p>
    </header>
    <?= subsigSectionTabs('transfer') ?>

    <?= flashAlerts('', $error) ?>
    <?php if ($notice !== ''): ?><?= alertBox('warning', $notice) ?><?php endif; ?>

    <section class="card">
        <div class="card-header">
            <h3><i class="fas fa-cloud-upload-alt" aria-hidden="true"></i> <?= et('Import Configuration') ?></h3>
        </div>

        <form method="POST" action="csv_import.php" enctype="multipart/form-data" id="uploadForm">
            <?= csrfField() ?>
            <input type="hidden" name="action" value="preview">

            <div class="form-grid">
                <div class="form-group form-group--wide">
                    <label for="csv_file"><?= et('CSV File Upload') ?></label>
                    <div class="upload-area" id="dropZone">
                        <input type="file" id="csv_file" name="csv_file" accept=".csv,text/csv" required>
                        <div class="upload-content" id="uploadContent">
                            <i class="fas fa-file-csv upload-icon" aria-hidden="true"></i>
                            <div class="upload-text"><?= et('Click to upload or drag & drop') ?></div>
                            <div class="upload-hint"><?= et('Max file size: 2MB. Format: UTF-8 CSV') ?></div>
                        </div>
                        <div class="file-selected-info" id="fileInfo" hidden>
                            <i class="fas fa-check-circle file-icon" aria-hidden="true"></i>
                            <div>
                                <div class="filename" id="fileNameDisplay"></div>
                                <div class="filesize" id="fileSizeDisplay"></div>
                            </div>
                        </div>
                    </div>
                </div>

                <div class="form-group">
                    <label for="template"><?= et('Signature Template') ?></label>
                    <select id="template" name="template" required>
                        <?php foreach ($templates as $file): ?>
                        <option value="<?= e($file) ?>"<?= $file === $form['template'] ? ' selected' : '' ?>><?= e(templateDisplayName($file)) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>

                <?php if ($is_admin && $users): ?>
                <div class="form-group">
                    <label for="user_id"><?= et('Assign to User') ?></label>
                    <select id="user_id" name="user_id">
                        <?php foreach ($users as $u): ?>
                        <option value="<?= (int)$u['id'] ?>"<?= (int)$u['id'] === (int)$form['user_id'] ? ' selected' : '' ?>><?= e($u['full_name'] ?: $u['username']) ?> (<?= e($u['username']) ?>)</option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <?php else: ?>
                <input type="hidden" name="user_id" value="<?= $user_id ?>">
                <?php endif; ?>

                <?php if ($is_admin): ?>
                <div class="form-group">
                    <label><?= et('Tag for imported signatures') ?></label>
                    <?= renderTagPicker($db, $form['tag'], '') ?>
                </div>
                <?php endif; ?>
            </div>

            <div class="form-actions">
                <button type="button" class="btn btn-danger" data-post="csv_import.php" data-params="<?= e(json_encode(['action' => 'cancel'])) ?>"
                        data-confirm="<?= et('Clear form settings?') ?>"><i class="fas fa-trash-alt" aria-hidden="true"></i> <?= et('Clear') ?></button>
                <button type="submit" class="btn btn-primary"><i class="fas fa-eye" aria-hidden="true"></i> <span class="btn-label"><?= et('Preview Import') ?></span></button>
            </div>
        </form>
    </section>

    <?php if ($totalRows > 0): ?>
    <section class="card">
        <div class="card-header">
            <h3><i class="fas fa-table" aria-hidden="true"></i> <?= et('Data Validation') ?></h3>
            <?php if ($previewTag !== ''): ?>
            <span class="preview-tag"><i class="fas fa-tag" aria-hidden="true"></i> <?= et('Tag') ?>: <strong><?= e($previewTag) ?></strong></span>
            <?php endif; ?>
            <?php if ($validRows > 0): ?>
            <button type="submit" form="importForm" class="btn btn-success btn-sm"><i class="fas fa-file-import" aria-hidden="true"></i> <?= et('Start Import') ?></button>
            <?php endif; ?>
        </div>

        <div class="preview-stats">
            <div class="stat-badge stat-valid"><i class="fas fa-check-circle" aria-hidden="true"></i> <?= et('{count} Valid', ['count' => $validRows]) ?></div>
            <div class="stat-badge stat-error"><i class="fas fa-exclamation-triangle" aria-hidden="true"></i> <?= et('{count} Errors', ['count' => $totalRows - $validRows]) ?></div>
            <div class="stat-badge stat-total"><i class="fas fa-list" aria-hidden="true"></i> <?= et('{count} Total', ['count' => $totalRows]) ?></div>
        </div>

        <div class="table-responsive">
            <table class="preview-table">
                <thead>
                    <tr>
                        <th class="col-row">#</th>
                        <th><?= et('Name') ?></th>
                        <th><?= et('Role') ?></th>
                        <th><?= et('Email') ?></th>
                        <th><?= et('Phone') ?></th>
                        <th><?= et('Mobile Number') ?></th>
                        <th><?= e(customFieldLabel()) ?></th>
                        <th><?= et('Status') ?></th>
                        <th><?= et('Issues') ?></th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($preview['rows'] as $row): ?>
                    <tr class="<?= $row['is_valid'] ? 'row-valid' : 'row-error' ?>">
                        <td><b><?= (int)$row['row'] ?></b></td>
                        <td><?= e($row['name']) ?></td>
                        <td><?= e($row['role']) ?></td>
                        <td><?= e($row['email']) ?></td>
                        <td><?= e($row['phone']) ?></td>
                        <td><?= e($row['mobile'] ?? '') ?></td>
                        <td><?= e($row['custom'] ?? '') ?></td>
                        <td><?= $row['is_valid'] ? '<span class="row-state row-state--valid">VALID</span>' : '<span class="row-state row-state--error">ERROR</span>' ?></td>
                        <td>
                            <?php if (!empty($row['errors'])): ?>
                            <ul class="error-list">
                                <?php foreach ($row['errors'] as $err): ?><li><?= e($err) ?></li><?php endforeach; ?>
                            </ul>
                            <?php elseif (!empty($row['notes'])): ?>
                            <ul class="note-list">
                                <?php foreach ((array)$row['notes'] as $note): ?><li><i class="fas fa-triangle-exclamation" aria-hidden="true"></i> <?= e((string)$note) ?></li><?php endforeach; ?>
                            </ul>
                            <?php else: ?>
                            <span class="no-issue">-</span>
                            <?php endif; ?>
                        </td>
                    </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>

        <?php if ($validRows > 0): ?>
        <div class="form-actions-centered">
            <button type="submit" form="cancelForm" class="btn btn-danger"><i class="fas fa-times" aria-hidden="true"></i> <?= et('Cancel') ?></button>
            <button type="submit" form="importForm" class="btn btn-success"><i class="fas fa-file-import" aria-hidden="true"></i> <?= et('Confirm & Import') ?></button>
        </div>
        <?php endif; ?>
    </section>
    <?php endif; ?>

    <section class="help-section">
        <div class="help-grid">
            <a href="sample_signatures.csv" download="sample_import.csv" class="help-card">
                <span class="help-icon"><i class="fas fa-download" aria-hidden="true"></i></span>
                <span class="help-text"><?= et('Download Sample CSV') ?></span>
            </a>
            <button type="button" class="help-card" id="btnGuide">
                <span class="help-icon"><i class="fas fa-info-circle" aria-hidden="true"></i></span>
                <span class="help-text"><?= et('View Format Guide') ?></span>
            </button>
        </div>
    </section>
</main>

<form id="importForm" method="POST" action="csv_import.php" hidden>
    <?= csrfField() ?>
    <input type="hidden" name="action" value="import">
</form>
<form id="cancelForm" method="POST" action="csv_import.php" hidden>
    <?= csrfField() ?>
    <input type="hidden" name="action" value="cancel">
</form>

<?= jsonDataBlock('csvImportConfig', $pageConfig) ?>
<script src="<?= e(assetUrl('js/alerts.js')) ?>"></script>
<script src="<?= e(assetUrl('js/post-action.js')) ?>"></script>
<script src="<?= e(assetUrl('js/tag-picker.js')) ?>"></script>
<script src="<?= e(assetUrl('js/csv-import.js')) ?>"></script>
</body>
</html>
