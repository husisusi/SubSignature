<?php
/**
 * admin_images.php - images used by signature templates: upload, list, view, delete.
 *
 * Administrators and technicians only; every action is POST + CSRF and is
 * answered with a redirect. Uploads are checked by their real content
 * (storeUploadedImage): only JPG, PNG, GIF and WEBP, never vector or other
 * files; names are made safe and never overwrite an existing file. The page
 * contains no inline script (CSP_STRICT_SCRIPTS) - file names are only ever
 * data (attributes, textContent), never part of script code.
 */
define('CSP_STRICT_SCRIPTS', true);
require_once 'includes/config.php';
require_once 'includes/template_admin.php';
requireStaff();

$admin_id = (int)$_SESSION['user_id'];
if (!is_dir(IMAGES_DIR)) {
    mkdir(IMAGES_DIR, 0755, true);
}

/** Stores the messages and returns to the library. */
function imagesRedirect(string $success, string $error): void
{
    if ($success !== '') {
        setFlash('success', $success);
    }
    if ($error !== '') {
        setFlash('error', $error);
    }
    header('Location: admin_images.php');
    exit;
}

// ---------------------------------------------------------------------
// ACTIONS
// ---------------------------------------------------------------------
if (postBodyTooLarge()) {
    imagesRedirect('', t('The upload is larger than this server accepts ({size}).', ['size' => formatBytes(iniSizeBytes('post_max_size'))]));
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    requireCsrf();
    $action = isset($_POST['upload_images']) ? 'upload_images' : (string)($_POST['action'] ?? '');

    if ($action === 'upload_images') {
        $stored = 0;
        $problems = [];
        $finfo = finfo_open(FILEINFO_MIME_TYPE);
        foreach (uploadedFileList('image_files', IMAGE_MAX_UPLOAD_FILES) as $file) {
            [$name, $problem] = storeUploadedImage($file, $finfo);
            if ($name !== '') {
                $stored++;
            } else {
                $problems[] = $problem;
            }
        }
        finfo_close($finfo);
        if ($stored > 0) {
            logSecurityEventToDB($db, 'IMAGES_UPLOADED', $admin_id, 'Count: ' . $stored);
        }
        imagesRedirect($stored > 0 ? t('Successfully uploaded {count} image(s).', ['count' => $stored]) : '', implode("\n", $problems));
    }

    if ($action === 'delete_image') {
        // Only library images (raster files directly in img/): never vector
        // graphics, .htaccess or anything outside the folder.
        $image = (string)($_POST['image'] ?? '');
        $path = IMAGES_DIR . '/' . $image;
        if (!isLibraryImageName($image) || !is_file($path) || !isPathInside($path, IMAGES_DIR)) {
            imagesRedirect('', t('Image not found!'));
        }
        if (!unlink($path)) {
            imagesRedirect('', t('Error deleting file. Check permissions.'));
        }
        logSecurityEventToDB($db, 'IMAGE_DELETED', $admin_id, $image);
        imagesRedirect(t('Image deleted successfully.'), '');
    }
    imagesRedirect('', '');
}

// ---------------------------------------------------------------------
// LIBRARY
// ---------------------------------------------------------------------
$images = listLibraryImages();
$usage = libraryImageUsage($images);
$limit = uploadLimitBytes(IMAGE_MAX_BYTES);
$message = popFlash('success');
$error = popFlash('error');
$pageConfig = ['i18n' => ['selected' => t('file(s) selected'), 'choose' => t('Click or drag files here')]];
?>
<!DOCTYPE html>
<html lang="<?= e(currentLang()) ?>" dir="<?= e(langDir()) ?>">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title><?= et('Image Management') ?> - SubSignature</title>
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
        <h2><?= et('Image Management') ?></h2>
        <p><?= et('Secure upload and management of images (Logos, Banners, etc.).') ?></p>
    </header>

    <?= flashAlerts($message, $error) ?>

    <div class="stat-cards">
        <div class="card stat-card">
            <div class="stat-card-label"><?= et('Total Images') ?></div>
            <div class="stat-card-value"><?= count($images) ?></div>
        </div>
    </div>

    <section class="card">
        <div class="card-header">
            <h3><i class="fas fa-images" aria-hidden="true"></i> <?= et('Media Library') ?></h3>
            <div class="header-actions">
                <button type="button" class="btn btn-sm btn-success" data-dialog-open="importModal"><i class="fas fa-upload" aria-hidden="true"></i> <?= et('Upload Images') ?></button>
            </div>
        </div>

        <div class="table-scroll">
            <table class="data-table">
                <thead>
                    <tr>
                        <th class="col-thumb"><?= et('Preview') ?></th>
                        <th><?= et('Filename') ?></th>
                        <th><?= et('Size') ?></th>
                        <th><?= et('Uploaded on') ?></th>
                        <th class="col-actions"><?= et('Actions') ?></th>
                    </tr>
                </thead>
                <tbody>
                    <?php if (!$images): ?>
                    <tr><td colspan="5" class="cell-empty"><?= et('No images uploaded yet.') ?></td></tr>
                    <?php endif; ?>
                    <?php foreach ($images as $img): ?>
                    <?php
                    $src = 'img/' . rawurlencode($img['filename']);
                    $usedIn = $usage[$img['filename']] ?? [];
                    ?>
                    <tr>
                        <td class="col-thumb">
                            <button type="button" class="thumb-btn" data-lightbox="<?= e($src) ?>" data-caption="<?= e($img['filename']) ?>">
                                <img src="<?= e($src) ?>" class="image-preview" alt="<?= et('Preview') ?>: <?= e($img['filename']) ?>" loading="lazy">
                            </button>
                        </td>
                        <td>
                            <code><?= e($img['filename']) ?></code>
                            <?php if ($usedIn): ?><span class="cell-note"><?= et('Used in: {templates}', ['templates' => implode(', ', $usedIn)]) ?></span><?php endif; ?>
                        </td>
                        <td class="cell-muted"><?= e(formatBytes($img['bytes'])) ?></td>
                        <td class="cell-muted"><?= e(date('d.m.Y H:i', $img['time'])) ?></td>
                        <td class="col-actions">
                            <div class="row-actions">
                                <button type="button" class="btn btn-sm btn-secondary" data-lightbox="<?= e($src) ?>" data-caption="<?= e($img['filename']) ?>" title="<?= et('View Full Image') ?>" aria-label="<?= et('View Full Image') ?>"><i class="fas fa-eye" aria-hidden="true"></i></button>
                                <button type="button" class="btn btn-sm btn-danger" data-post="admin_images.php"
                                        data-params="<?= e(json_encode(['action' => 'delete_image', 'image' => $img['filename']])) ?>"
                                        data-confirm="<?= $usedIn ? et('Really delete image? It is used in: {templates}.', ['templates' => implode(', ', $usedIn)]) : et('Really delete image?') ?>"
                                        title="<?= et('Delete') ?>" aria-label="<?= et('Delete') ?>"><i class="fas fa-trash" aria-hidden="true"></i></button>
                            </div>
                        </td>
                    </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </section>
</main>

<div id="importModal" class="modal-overlay" role="dialog" aria-modal="true" aria-labelledby="images-upload" hidden>
    <div class="modal-box">
        <button type="button" class="modal-close" data-dialog-close aria-label="<?= et('Close') ?>">&times;</button>
        <div class="modal-header">
            <h3 id="images-upload" class="settings-anchor"><i class="fas fa-cloud-upload-alt modal-title-icon" aria-hidden="true"></i> <?= et('Upload Images') ?></h3>
            <p class="modal-text"><?= eth('Allowed: {types} (max {size})', ['types' => '<code>.jpg, .jpeg, .png, .gif, .webp</code>', 'size' => e(formatBytes($limit))]) ?></p>
        </div>
        <form method="POST" action="admin_images.php" enctype="multipart/form-data">
            <?= csrfField() ?>
            <input type="hidden" name="action" value="upload_images">
            <div class="upload-area" data-upload-area>
                <input type="file" name="image_files[]" class="upload-input" accept=".jpg,.jpeg,.png,.gif,.webp,image/jpeg,image/png,image/gif,image/webp" multiple required>
                <i class="fas fa-file-image upload-area-icon" aria-hidden="true"></i>
                <div class="upload-area-text" id="uploadText"><?= et('Click or drag files here') ?></div>
                <div class="upload-area-hint"><?= et('Files will be automatically safely renamed') ?></div>
            </div>
            <div class="modal-actions">
                <button type="button" class="btn btn-secondary" data-dialog-close><?= et('Cancel') ?></button>
                <button type="submit" class="btn btn-primary"><?= et('Upload') ?></button>
            </div>
        </form>
    </div>
</div>

<!-- Full-size view: the image and its name are set by js/images.js (src and textContent). -->
<div id="lightboxOverlay" class="modal-overlay lightbox" role="dialog" aria-modal="true" aria-label="<?= et('Full Preview') ?>" hidden>
    <button type="button" id="lightboxClose" class="lightbox-close" data-dialog-close aria-label="<?= et('Close') ?>">&times;</button>
    <img id="lightboxImage" class="lightbox-img" src="data:," alt="<?= et('Full Preview') ?>">
    <div id="lightboxCaption" class="lightbox-caption"></div>
</div>

<?= jsonDataBlock('uploadAreaConfig', $pageConfig) ?>
<script src="<?= e(assetUrl('js/post-action.js')) ?>"></script>
<script src="<?= e(assetUrl('js/dialogs.js')) ?>"></script>
<script src="<?= e(assetUrl('js/upload-area.js')) ?>"></script>
<script src="<?= e(assetUrl('js/images.js')) ?>"></script>
</body>
</html>
