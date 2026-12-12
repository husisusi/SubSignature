<?php
/**
 * uploads.php - shared helpers for file uploads (Design section, Gmail key).
 *
 * PHP's own limits (upload_max_filesize, post_max_size) are read once here, so
 * every upload form names the real limit and explains a file that PHP dropped
 * instead of answering with "upload failed" or a CSRF error.
 */

if (!defined('SUBSIG_BOOTSTRAPPED')) {
    http_response_code(404);
    exit;
}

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

/**
 * The file of a single upload field as [name, tmp, error, size], or null when
 * no file was chosen. Arrays (name="field[]") are refused here on purpose.
 */
function uploadedSingleFile(string $field): ?array
{
    $file = $_FILES[$field] ?? null;
    if (!is_array($file) || is_array($file['name'] ?? null) || is_array($file['error'] ?? null)) {
        return null;
    }
    $error = (int)($file['error'] ?? UPLOAD_ERR_NO_FILE);
    if ($error === UPLOAD_ERR_NO_FILE) {
        return null;
    }
    return [
        'name'  => cleanText(basename((string)($file['name'] ?? '')), 120),
        'tmp'   => (string)($file['tmp_name'] ?? ''),
        'error' => $error,
        'size'  => (int)($file['size'] ?? 0),
    ];
}
