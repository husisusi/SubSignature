<?php
/**
 * process_import.php - result of the last CSV import.
 *
 * The import itself runs in csv_import.php (POST + CSRF); this page only shows
 * its summary from the session. A reload shows the same summary and never
 * imports anything again. Without a summary it goes back to the upload page.
 */
define('CSP_STRICT_SCRIPTS', true);
require_once 'includes/config.php';
requireLogin();

$result = $_SESSION['csv_import_result'] ?? null;
if (!is_array($result)) {
    header('Location: csv_import.php');
    exit;
}

$imported = (int)$result['imported'];
$failed = (int)$result['failed'];
$total = (int)$result['total'];
$errors = array_map('strval', (array)($result['errors'] ?? []));
?>
<!DOCTYPE html>
<html lang="<?= e(currentLang()) ?>" dir="<?= e(langDir()) ?>">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title><?= et('Import Results') ?> - SubSignature</title>
<?= i18nHead() ?>
<script src="<?= e(assetUrl('js/theme.js')) ?>"></script>
<link rel="stylesheet" href="<?= e(assetUrl('css/theme.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/style.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/all.min.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/transfer.css')) ?>">
</head>
<body>

<?php include __DIR__ . '/includes/sidebar.php'; ?>

<main class="main-content">
    <header class="page-header">
        <h2><?= et('Import Results') ?></h2>
        <p><?= et('Processing complete for {count} records.', ['count' => $total]) ?></p>
    </header>
    <?= subsigSectionTabs('transfer') ?>

    <?php if ($failed > 0): ?>
    <?= alertBox('warning', t('{ok} signatures imported, {failed} failed. See the details below.', ['ok' => $imported, 'failed' => $failed])) ?>
    <?php else: ?>
    <?= alertBox('success', t('Successfully imported {count} signatures!', ['count' => $imported])) ?>
    <?php endif; ?>
    <?php if ((string)($result['address'] ?? '') !== ''): ?>
    <?= alertBox('info', (string)$result['address']) ?>
    <?php endif; ?>

    <div class="result-stats-grid">
        <div class="result-card success">
            <span class="result-label"><?= et('Success') ?></span>
            <span class="result-number"><?= $imported ?></span>
            <i class="fas fa-check-circle" aria-hidden="true"></i>
        </div>
        <div class="result-card error">
            <span class="result-label"><?= et('Failed') ?></span>
            <span class="result-number"><?= $failed ?></span>
            <i class="fas fa-times-circle" aria-hidden="true"></i>
        </div>
        <div class="result-card total">
            <span class="result-label"><?= et('Total Processed') ?></span>
            <span class="result-number"><?= $total ?></span>
            <i class="fas fa-file-csv" aria-hidden="true"></i>
        </div>
    </div>

    <section class="card">
        <div class="card-header">
            <h3><i class="fas fa-info-circle" aria-hidden="true"></i> <?= et('Import Summary') ?></h3>
        </div>
        <ul class="details-list">
            <li><strong><?= et('Assigned User:') ?></strong><span><?= e($result['user']) ?></span></li>
            <li><strong><?= et('Template Used:') ?></strong><span><?= e($result['template']) ?></span></li>
            <?php if ((string)$result['tag'] !== ''): ?>
            <li><strong><?= et('Tag:') ?></strong><span><?= e($result['tag']) ?></span></li>
            <?php endif; ?>
            <li><strong><?= et('Timestamp:') ?></strong><span><?= e(date('d.m.Y H:i:s', (int)$result['time'])) ?></span></li>
        </ul>

        <?php if ($errors): ?>
        <div class="error-log">
            <h4><i class="fas fa-exclamation-triangle" aria-hidden="true"></i> <?= et('Import Errors') ?></h4>
            <?php foreach ($errors as $err): ?>
            <div class="error-item"><?= e($err) ?></div>
            <?php endforeach; ?>
        </div>
        <?php endif; ?>
    </section>

    <section>
        <h3 class="next-title"><?= et('What would you like to do next?') ?></h3>
        <div class="action-cards">
            <a href="all_signatures.php" class="action-card">
                <i class="fas fa-list-ul action-icon" aria-hidden="true"></i>
                <strong><?= et('View Signatures') ?></strong>
                <span class="action-hint"><?= et('See all created signatures') ?></span>
            </a>
            <a href="csv_import.php" class="action-card">
                <i class="fas fa-file-upload action-icon" aria-hidden="true"></i>
                <strong><?= et('Import More') ?></strong>
                <span class="action-hint"><?= et('Upload another CSV file') ?></span>
            </a>
            <a href="download_all.php" class="action-card">
                <i class="fas fa-download action-icon" aria-hidden="true"></i>
                <strong><?= et('Download All') ?></strong>
                <span class="action-hint"><?= et('Get ZIP of all signatures') ?></span>
            </a>
        </div>
    </section>
</main>

</body>
</html>
