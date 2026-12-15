<?php
/**
 * csv_import.php - reading and importing CSV files of signatures.
 *
 * Used by the CSV import page (csv_import.php, upload + preview + confirm) and
 * the result page (process_import.php). Every row is validated with the same
 * rules as the generator; values are stored as plain text and escaped when
 * rendered. Nothing is written before the user has confirmed the preview.
 */

if (!defined('SUBSIG_BOOTSTRAPPED')) {
    http_response_code(404);
    exit;
}

const CSV_MAX_FILE_BYTES = 2097152;  // 2 MB
const CSV_MAX_ROWS       = 2000;
/** Longest line read at once; real rows are far shorter (every field has a length limit). */
const CSV_MAX_LINE       = 4096;

/**
 * Columns of the import file: [required, optional]. Job title and phone are
 * required unless they were made optional (System -> Settings -> Required fields).
 */
function csvImportColumns(): array
{
    $required = ['name', 'email'];
    $optional = ['mobile', 'custom'];
    foreach (['role', 'phone'] as $col) {
        if (signatureFieldRequired($col)) {
            $required[] = $col;
        } else {
            $optional[] = $col;
        }
    }
    return [$required, $optional];
}

/**
 * Checks an uploaded file (from $_FILES). Returns an error text, or '' when the
 * file may be read.
 */
function csvUploadError($upload): string
{
    if (!is_array($upload)) {
        return t('No file selected or upload failed.');
    }
    $code = (int)($upload['error'] ?? UPLOAD_ERR_NO_FILE);
    // A file above the server's own upload limit arrives without content.
    if ($code === UPLOAD_ERR_INI_SIZE || $code === UPLOAD_ERR_FORM_SIZE) {
        return t('File too large (Max 2MB).');
    }
    $tmp = (string)($upload['tmp_name'] ?? '');
    if ($code !== UPLOAD_ERR_OK || $tmp === '' || !is_uploaded_file($tmp)) {
        return t('No file selected or upload failed.');
    }
    if ((int)($upload['size'] ?? 0) > CSV_MAX_FILE_BYTES) {
        return t('File too large (Max 2MB).');
    }
    $type = function_exists('mime_content_type') ? (string)mime_content_type($tmp) : 'text/plain';
    if (!in_array($type, ['text/plain', 'text/csv', 'application/csv', 'application/vnd.ms-excel', 'inode/x-empty'], true)
        || !preg_match('/\.csv$/i', (string)($upload['name'] ?? ''))) {
        return t('Invalid file type. Please upload a CSV file.');
    }
    return '';
}

/**
 * Reads a CSV file and validates every row.
 *
 * Accepts a UTF-8 BOM and "," or ";" as delimiter (spreadsheet programs in many
 * locales write ";"); header names are matched case-insensitively; empty lines
 * are skipped; at most $maxRows rows are read.
 *
 * @return array ['rows' => [...], 'valid' => int, 'error' => string, 'notice' => string]
 *               A non-empty 'error' means the file cannot be used at all.
 */
function parseSignatureCsv(string $path, int $maxRows = CSV_MAX_ROWS): array
{
    $result = ['rows' => [], 'valid' => 0, 'error' => '', 'notice' => ''];
    $handle = (is_file($path) && is_readable($path)) ? fopen($path, 'r') : false;
    if ($handle === false) {
        $result['error'] = t('The file could not be read.');
        return $result;
    }
    try {
        if (fread($handle, 3) !== "\xEF\xBB\xBF") {
            rewind($handle);
        }
        $start = ftell($handle);
        $firstLine = (string)fgets($handle);
        fseek($handle, $start);
        $delimiter = substr_count($firstLine, ';') > substr_count($firstLine, ',') ? ';' : ',';

        $headers = fgetcsv($handle, CSV_MAX_LINE, $delimiter, '"', '\\');
        if (!$headers || $headers === [null]) {
            $result['error'] = t('Empty or invalid CSV file.');
            return $result;
        }

        [$required, $optional] = csvImportColumns();
        $known = array_merge($required, $optional);
        $map = [];
        foreach ($headers as $index => $header) {
            $name = mb_strtolower(trim((string)$header), 'UTF-8');
            if (in_array($name, $known, true) && !isset($map[$name])) {
                $map[$name] = $index;
            }
        }
        $missing = array_values(array_diff($required, array_keys($map)));
        if ($missing) {
            $result['error'] = t('Missing required columns: {columns}', ['columns' => implode(', ', $missing)]);
            return $result;
        }

        $line = 1;
        while (($data = fgetcsv($handle, CSV_MAX_LINE, $delimiter, '"', '\\')) !== false) {
            $line++;
            if (count(array_filter($data, static function ($v) { return trim((string)$v) !== ''; })) === 0) {
                continue; // empty line
            }
            if (count($result['rows']) >= $maxRows) {
                $result['notice'] = t('Only the first {max} rows are processed per import.', ['max' => $maxRows]);
                break;
            }
            $fields = [];
            foreach (['name', 'role', 'email', 'phone', 'mobile', 'custom'] as $field) {
                $fields[$field] = isset($map[$field]) ? (string)($data[$map[$field]] ?? '') : '';
            }
            [$clean, $errors] = validateSignatureFields($fields, true);
            $valid = !$errors;
            if ($valid) {
                $result['valid']++;
            }
            $result['rows'][] = [
                'row'    => $line - 1,
                'name'   => $clean['name'],   'role'   => $clean['role'],
                'email'  => $clean['email'],  'phone'  => $clean['phone'],
                'mobile' => $clean['mobile'], 'custom' => $clean['custom'],
                'errors' => $errors, 'is_valid' => $valid,
            ];
        }
    } finally {
        fclose($handle);
    }
    return $result;
}

/**
 * Email address rules for a parsed CSV preview (2.1.1):
 *   - a user (not staff) may only import rows with the address of their own
 *     account while the own-address rule is on: other rows become errors;
 *   - every valid row gets notes when its address is already used by active
 *     signatures (they are deactivated on import, or only reported - setting)
 *     or appears more than once in the file (the last row wins).
 * Returns the parsed result with updated rows, 'valid' count and 'replaces'.
 */
function csvCheckAddresses($db, array $parsed, int $actorId, bool $actorIsStaff): array
{
    $policy = addressDuplicatePolicy($db);
    $inFile = [];
    foreach ($parsed['rows'] as $row) {
        if (!empty($row['is_valid'])) {
            $key = addressKey((string)$row['email']);
            $inFile[$key] = ($inFile[$key] ?? 0) + 1;
        }
    }
    $valid = 0;
    $replaces = 0;
    foreach ($parsed['rows'] as $i => $row) {
        $row['notes'] = [];
        if (!empty($row['is_valid'])) {
            $error = signatureAddressError($db, $actorId, $actorIsStaff, (string)$row['email']);
            if ($error !== '') {
                $row['is_valid'] = false;
                $row['errors'][] = $error;
            }
        }
        if (!empty($row['is_valid'])) {
            $valid++;
            $inUse = count(activeSignaturesWithAddress($db, (string)$row['email']));
            if ($inUse > 0) {
                $replaces += $policy === ADDRESS_POLICY_DEACTIVATE ? $inUse : 0;
                $row['notes'][] = $policy === ADDRESS_POLICY_DEACTIVATE
                    ? t('Address already used by active signatures: {count}. They will be deactivated.', ['count' => $inUse])
                    : t('Address already used by active signatures: {count}.', ['count' => $inUse]);
            }
            if (($inFile[addressKey((string)$row['email'])] ?? 0) > 1) {
                $row['notes'][] = $policy === ADDRESS_POLICY_DEACTIVATE
                    ? t('This address appears more than once in the file. The last row stays active.')
                    : t('This address appears more than once in the file.');
            }
        }
        $parsed['rows'][$i] = $row;
    }
    $parsed['valid'] = $valid;
    $parsed['replaces'] = $replaces;
    return $parsed;
}

/** True if the user exists and is active. */
function importTargetActive(SQLite3 $db, int $userId): bool
{
    $st = $db->prepare('SELECT 1 FROM users WHERE id = ? AND is_active = 1');
    $st->bindValue(1, $userId, SQLITE3_INTEGER);
    return (bool)$st->execute()->fetchArray(SQLITE3_NUM);
}

/**
 * Writes the valid rows of a confirmed preview: all rows or none (one
 * transaction). Every row is validated again. The optional tag is created
 * here, inside the transaction, never while previewing.
 *
 * Every row also follows the email address rules (2.1.1): the actor may use
 * the address (own-address rule), and older active signatures with the same
 * address are deactivated or only counted (duplicate rule).
 *
 * @param array $import ['user_id' => int, 'template' => string, 'tag' => choice, 'rows' => [...]]
 * @param int   $actorId      the person importing (not the target user)
 * @param bool  $actorIsStaff technician or administrator
 * @return array ['imported' => int, 'failed' => int, 'errors' => string[], 'tag_id' => int, 'rule' => applyAddressRule() total]
 */
function runCsvImport(SQLite3 $db, array $import, int $actorId, bool $actorIsStaff): array
{
    $result = ['imported' => 0, 'failed' => 0, 'errors' => [], 'tag_id' => 0, 'rule' => ['others' => 0, 'deactivated' => 0, 'ids' => []]];
    $userId = (int)$import['user_id'];
    $template = resolveTemplateName($import['template'] ?? '');
    $rows = array_slice(array_values(array_filter((array)($import['rows'] ?? []), static function ($r) {
        return is_array($r) && !empty($r['is_valid']);
    })), 0, CSV_MAX_ROWS);
    $tagChoice = (array)($import['tag'] ?? []) + ['id' => 0, 'new' => '', 'color' => 'blue'];

    $db->exec('BEGIN IMMEDIATE');
    try {
        $tagId = applyImportTagChoice($db, $tagChoice);
        $insert = $db->prepare("INSERT INTO user_signatures (user_id, name, role, email, phone, mobile, custom, template, source)
                                VALUES (:uid, :name, :role, :email, :phone, :mobile, :custom, :tpl, 'csv')");
        $tag = $db->prepare('INSERT OR IGNORE INTO signature_tag_map (signature_id, tag_id) VALUES (:sid, :tag)');
        foreach ($rows as $index => $row) {
            [$clean, $errors] = validateSignatureFields($row, true);
            if (!$errors && ($addressError = signatureAddressError($db, $actorId, $actorIsStaff, $clean['email'])) !== '') {
                $errors[] = $addressError;
            }
            if ($errors) {
                $result['failed']++;
                $result['errors'][] = t('Row {row}: {details}', ['row' => (int)($row['row'] ?? $index + 1), 'details' => implode(' ', $errors)]);
                continue;
            }
            $insert->bindValue(':uid', $userId, SQLITE3_INTEGER);
            foreach (['name', 'role', 'email', 'phone', 'mobile', 'custom'] as $field) {
                $insert->bindValue(':' . $field, $clean[$field], SQLITE3_TEXT);
            }
            $insert->bindValue(':tpl', $template, SQLITE3_TEXT);
            $insert->execute();
            $insert->reset();
            $newId = (int)$db->lastInsertRowID();
            // Duplicate rule per row: rows are written in file order, so of
            // several rows with one address the last one stays active.
            $result['rule'] = addressRuleAdd($result['rule'], applyAddressRule($db, $clean['email'], $newId));
            if ($tagId > 0) {
                $tag->bindValue(':sid', $newId, SQLITE3_INTEGER);
                $tag->bindValue(':tag', $tagId, SQLITE3_INTEGER);
                $tag->execute();
                $tag->reset();
            }
            $result['imported']++;
        }
        $db->exec('COMMIT');
        $result['tag_id'] = $tagId;
    } catch (Throwable $e) {
        $db->exec('ROLLBACK');
        error_log('CSV import failed: ' . $e->getMessage());
        $result['errors'][] = t('The import failed and was rolled back. No rows were saved.');
        $result['failed'] += $result['imported'];
        $result['imported'] = 0;
        $result['tag_id'] = 0;
        $result['rule'] = ['others' => 0, 'deactivated' => 0, 'ids' => []];
    }
    return $result;
}
