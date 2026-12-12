<?php
/**
 * template_admin.php - helpers of the Design section (templates, editor,
 * backup, images). Administrators and technicians only; every page that
 * includes this file calls requireStaff() itself.
 *
 * The checks for template content and uploaded images live here once, so the
 * editor and the HTML import (and the image upload) apply exactly the same
 * rules.
 */

if (!defined('SUBSIG_BOOTSTRAPPED')) {
    http_response_code(404);
    exit;
}

const TEMPLATE_MAX_BYTES = 524288;           // 512 KB per template
const TEMPLATE_MAX_IMPORT_FILES = 20;
const IMAGE_MAX_BYTES = 5242880;             // 5 MB per image
const IMAGE_MAX_UPLOAD_FILES = 20;
const IMAGE_EXTENSIONS = ['jpg', 'jpeg', 'png', 'gif', 'webp'];
const IMAGE_MIME_TYPES = ['image/jpeg', 'image/png', 'image/gif', 'image/webp'];

// ---------------------------------------------------------------------
// Upload limits of PHP itself
// ---------------------------------------------------------------------

/** A php.ini size ("2M", "512K", "1G", "8388608") in bytes; 0 = no limit. */
function iniSizeBytes(string $key): int
{
    $raw = trim((string)ini_get($key));
    if ($raw === '' || $raw === '-1') {
        return 0;
    }
    $number = (float)$raw;
    switch (strtolower(substr($raw, -1))) {
        case 'g': $number *= 1024;  // no break
        case 'm': $number *= 1024;  // no break
        case 'k': $number *= 1024;
    }
    return (int)$number;
}

/** Largest file this server accepts: the application limit or PHP's own, whichever is lower. */
function uploadLimitBytes(int $appLimit): int
{
    $limit = $appLimit;
    foreach (['upload_max_filesize', 'post_max_size'] as $key) {
        $php = iniSizeBytes($key);
        if ($php > 0 && $php < $limit) {
            $limit = $php;
        }
    }
    return $limit;
}

/** "512 KB", "5 MB", "1.5 MB" */
function formatBytes(int $bytes): string
{
    if ($bytes >= 1048576) {
        return rtrim(rtrim(number_format($bytes / 1048576, 2, '.', ''), '0'), '.') . ' MB';
    }
    return rtrim(rtrim(number_format($bytes / 1024, 2, '.', ''), '0'), '.') . ' KB';
}

/**
 * True when PHP dropped a POST body because it was larger than post_max_size:
 * then even the CSRF token is missing, so the page explains it instead of
 * answering with a security error.
 */
function postBodyTooLarge(): bool
{
    $limit = iniSizeBytes('post_max_size');
    return ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && empty($_POST) && empty($_FILES)
        && $limit > 0 && (int)($_SERVER['CONTENT_LENGTH'] ?? 0) > $limit;
}

/** The files of a multiple upload field as a list of [name, tmp_name, error, size]. */
function uploadedFileList(string $field, int $max): array
{
    $files = $_FILES[$field] ?? null;
    if (!is_array($files) || !is_array($files['name'] ?? null)) {
        return [];
    }
    $list = [];
    foreach (array_keys($files['name']) as $i) {
        if (count($list) >= $max) {
            break;
        }
        $error = (int)($files['error'][$i] ?? UPLOAD_ERR_NO_FILE);
        if ($error === UPLOAD_ERR_NO_FILE) {
            continue;
        }
        $list[] = [
            'name'  => cleanText(basename((string)$files['name'][$i]), 120),
            'tmp'   => (string)($files['tmp_name'][$i] ?? ''),
            'error' => $error,
            'size'  => (int)($files['size'][$i] ?? 0),
        ];
    }
    return $list;
}

/** Error text for an upload error code ('' = uploaded). */
function uploadErrorText(array $file, int $limit): string
{
    if ($file['error'] === UPLOAD_ERR_INI_SIZE || $file['error'] === UPLOAD_ERR_FORM_SIZE) {
        return t('{file}: File is too large (max {size}).', ['file' => $file['name'], 'size' => formatBytes($limit)]);
    }
    if ($file['error'] !== UPLOAD_ERR_OK) {
        return t('{file}: Upload failed (error code {code}).', ['file' => $file['name'], 'code' => $file['error']]);
    }
    if ($file['tmp'] === '' || !is_uploaded_file($file['tmp'])) {
        return t('{file}: Invalid upload source.', ['file' => $file['name']]);
    }
    if ($file['size'] > $limit) {
        return t('{file}: File is too large (max {size}).', ['file' => $file['name'], 'size' => formatBytes($limit)]);
    }
    return '';
}

// ---------------------------------------------------------------------
// Templates
// ---------------------------------------------------------------------

/**
 * Checks the content of a template before it is stored (editor and import).
 * Returns an error text, or '' when the content may be saved - it is then
 * still passed through sanitizeTemplateHtml().
 */
function templateContentError(string $content): string
{
    if (trim($content) === '') {
        return t('Template content is required!');
    }
    if (strlen($content) > TEMPLATE_MAX_BYTES) {
        return t('Template is too large (max 512 KB).');
    }
    if (strpos($content, '<?') !== false) {
        return t('PHP / XML processing instructions are not allowed in templates.');
    }
    if (!mb_check_encoding($content, 'UTF-8')) {
        return t('The template must be UTF-8 encoded.');
    }
    return '';
}

/** "Modern Blue" / "modern-blue.html" -> "signature_modern_blue.html" (may still be invalid: check it). */
function templateFileNameFor(string $label): string
{
    $base = strtolower((string)preg_replace('/\.html?$/i', '', trim($label)));
    $base = trim((string)preg_replace('/[^a-z0-9_-]+/', '_', $base), '_');
    if (strpos($base, 'signature_') === 0) {
        $base = substr($base, 10);
    }
    return 'signature_' . substr($base, 0, 70) . '.html';
}

/** Number of signatures per template, in one query. */
function templateUsageCounts(SQLite3 $db): array
{
    $counts = [];
    $res = $db->query('SELECT template, COUNT(*) AS c FROM user_signatures GROUP BY template');
    while ($row = $res->fetchArray(SQLITE3_ASSOC)) {
        $counts[(string)$row['template']] = (int)$row['c'];
    }
    return $counts;
}

/** Stores the default template (templates/default_config.txt). */
function storeDefaultTemplate(string $name): bool
{
    return file_put_contents(TEMPLATES_DIR . '/default_config.txt', $name, LOCK_EX) !== false;
}

// ---------------------------------------------------------------------
// Images
// ---------------------------------------------------------------------

/** True for a file name the image library manages (raster images only). */
function isLibraryImageName(string $name): bool
{
    return $name !== '' && $name[0] !== '.' && basename($name) === $name
        && in_array(strtolower(pathinfo($name, PATHINFO_EXTENSION)), IMAGE_EXTENSIONS, true);
}

/** Images of the library, newest first: [filename, bytes, time]. */
function listLibraryImages(): array
{
    $images = [];
    foreach (is_dir(IMAGES_DIR) ? (scandir(IMAGES_DIR) ?: []) : [] as $name) {
        $path = IMAGES_DIR . '/' . $name;
        if (isLibraryImageName($name) && is_file($path)) {
            $images[] = ['filename' => $name, 'bytes' => (int)filesize($path), 'time' => (int)filemtime($path)];
        }
    }
    usort($images, static function ($a, $b) {
        return [$b['time'], $a['filename']] <=> [$a['time'], $b['filename']];
    });
    return $images;
}

/**
 * Which templates refer to which image ("img/logo.png" in the template source):
 * filename => [template display names]. Helps before deleting an image.
 */
function libraryImageUsage(array $images): array
{
    $sources = [];
    foreach (array_merge(listSignatureTemplates(), ['email_notification.html']) as $file) {
        $path = TEMPLATES_DIR . '/' . $file;
        if (is_file($path)) {
            $label = $file === 'email_notification.html' ? t('Notification mail wrapper') : templateDisplayName($file);
            $sources[$label] = (string)file_get_contents($path);
        }
    }
    $usage = [];
    foreach ($images as $img) {
        $pattern = '~(?<![A-Za-z0-9_.-])img/' . preg_quote($img['filename'], '~') . '(?![A-Za-z0-9_.-])~';
        foreach ($sources as $label => $html) {
            if (preg_match($pattern, $html)) {
                $usage[$img['filename']][] = $label;
            }
        }
    }
    return $usage;
}

/**
 * Checks and stores one uploaded image. Returns [stored file name, error text].
 * The real content type is checked (not the name or the browser's claim), the
 * file must be a readable raster image, and the name is made safe and unique.
 */
function storeUploadedImage(array $file, $finfo): array
{
    $limit = uploadLimitBytes(IMAGE_MAX_BYTES);
    $error = uploadErrorText($file, $limit);
    if ($error !== '') {
        return ['', $error];
    }
    $ext = strtolower(pathinfo($file['name'], PATHINFO_EXTENSION));
    if (!in_array($ext, IMAGE_EXTENSIONS, true)) {
        return ['', t('{file}: Only JPG, PNG, GIF and WEBP are allowed.', ['file' => $file['name']])];
    }
    if (!in_array((string)finfo_file($finfo, $file['tmp']), IMAGE_MIME_TYPES, true)) {
        return ['', t('{file}: The content does not match the file type.', ['file' => $file['name']])];
    }
    if (@getimagesize($file['tmp']) === false) {
        return ['', t('{file}: File is not a valid image.', ['file' => $file['name']])];
    }

    $safe = substr((string)preg_replace('/[^a-z0-9_-]/', '', strtolower(pathinfo($file['name'], PATHINFO_FILENAME))), 0, 60);
    if ($safe === '') {
        $safe = 'img_' . bin2hex(random_bytes(4));
    }
    $name = $safe . '.' . $ext;
    if (file_exists(IMAGES_DIR . '/' . $name)) {
        $name = $safe . '_' . bin2hex(random_bytes(3)) . '.' . $ext; // never overwrite
    }
    if (!move_uploaded_file($file['tmp'], IMAGES_DIR . '/' . $name)) {
        return ['', t('{file}: Failed to save file.', ['file' => $file['name']])];
    }
    @chmod(IMAGES_DIR . '/' . $name, 0644);
    return [$name, ''];
}
