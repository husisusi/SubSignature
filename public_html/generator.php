<?php
/**
 * generator.php - create, preview and manage the user's own signatures.
 *
 * Request flow:
 *   1. actions (POST + CSRF): save, delete one, delete all - always limited to
 *      the logged-in user by the SQL statement itself; answered with a redirect.
 *      Saving follows the email address rules (includes/signature_addresses.php):
 *      users only their own address (setting), and an address already in use
 *      deactivates the older signatures (or only warns, setting).
 *   2. form defaults (account data, or the form of a refused save)
 *   3. list of the user's signatures with search and pages
 *   4. page
 *
 * The page contains no inline script: behaviour lives in js/generator.js,
 * settings and templates come as JSON data blocks. The Content-Security-Policy
 * of this page therefore forbids inline scripts (CSP_STRICT_SCRIPTS).
 */
define('CSP_STRICT_SCRIPTS', true);
require_once 'includes/config.php';
requireLogin();

$user_id = (int)$_SESSION['user_id'];

// ---------------------------------------------------------------------
// 1. ACTIONS (POST + CSRF)
// ---------------------------------------------------------------------
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    requireCsrf();
    $action = (string)($_POST['action'] ?? '');

    switch ($action) {
        case 'save':
            [$fields, $errors] = validateSignatureFields($_POST, true);
            $template = resolveTemplateName($_POST['template'] ?? '');
            // The page refills the form with these values (also after a refused save).
            $_SESSION['form_data'] = $fields + ['template' => $template];
            if (!$errors && ($addressError = signatureAddressError($db, $user_id, isStaff(), $fields['email'])) !== '') {
                $errors[] = $addressError;
            }
            if ($errors) {
                setFlash('error', implode(' ', $errors));
                break;
            }
            // Insert and address rule in one transaction: all or nothing.
            $db->exec('BEGIN IMMEDIATE');
            try {
                $stmt = $db->prepare('INSERT INTO user_signatures (user_id, name, role, email, phone, mobile, custom, template)
                                      VALUES (:uid, :name, :role, :email, :phone, :mobile, :custom, :tpl)');
                $stmt->bindValue(':uid', $user_id, SQLITE3_INTEGER);
                foreach (['name', 'role', 'email', 'phone', 'mobile', 'custom'] as $field) {
                    $stmt->bindValue(':' . $field, $fields[$field], SQLITE3_TEXT);
                }
                $stmt->bindValue(':tpl', $template, SQLITE3_TEXT);
                $stmt->execute();
                $rule = applyAddressRule($db, $fields['email'], (int)$db->lastInsertRowID());
                $db->exec('COMMIT');
            } catch (Exception $e) {
                $db->exec('ROLLBACK');
                throw $e;
            }
            logAddressRule($db, $user_id, 'generator', $rule);
            setFlash('success', trim(t('Signature saved successfully!') . ' ' . addressRuleMessage($rule)));
            break;

        case 'delete':
            // Only the owner's signature: the user ID is part of the statement.
            $stmt = $db->prepare('DELETE FROM user_signatures WHERE id = :id AND user_id = :uid');
            $stmt->bindValue(':id', (int)($_POST['id'] ?? 0), SQLITE3_INTEGER);
            $stmt->bindValue(':uid', $user_id, SQLITE3_INTEGER);
            $stmt->execute();
            if ($db->changes() > 0) {
                setFlash('success', t('Signature deleted.'));
            }
            break;

        case 'delete_all':
            $stmt = $db->prepare('DELETE FROM user_signatures WHERE user_id = :uid');
            $stmt->bindValue(':uid', $user_id, SQLITE3_INTEGER);
            $stmt->execute();
            setFlash('success', t('All signatures deleted successfully!'));
            break;
    }

    header('Location: generator.php');
    exit;
}

$message = popFlash('success');
$errorMessage = popFlash('error');

// ---------------------------------------------------------------------
// 2. FORM DEFAULTS
// ---------------------------------------------------------------------
// After a save (or a refused save) the form shows the values just sent;
// otherwise the account's name and email address are filled in.
$formData = $_SESSION['form_data'] ?? null;
unset($_SESSION['form_data']);
$refilled = is_array($formData);
$formData = $refilled ? $formData : [];

// Own-address rule (2.1.1): a user can only use the address of their account,
// so the field shows that address and cannot be edited.
$ownAddressOnly = !isStaff() && addressOwnOnly($db);
$ownAddress = $ownAddressOnly ? accountEmail($db, $user_id) : '';
if ($ownAddressOnly) {
    $formData['email'] = $ownAddress;
}
$form = [
    'name'   => (string)($formData['name'] ?? ($_SESSION['full_name'] ?? '')),
    'role'   => (string)($formData['role'] ?? ''),
    'email'  => (string)($formData['email'] ?? ($_SESSION['email'] ?? '')),
    'phone'  => (string)($formData['phone'] ?? ''),
    'mobile' => (string)($formData['mobile'] ?? ''),
    'custom' => (string)($formData['custom'] ?? ''),
];
// On a fresh page load the administrator's default template is preselected.
$selectedTemplate = getDefaultTemplateName();

// Templates for the dropdown and for the live preview. The HTML is passed
// through the server-side sanitiser here and again in the browser.
$templates = [];
foreach (listSignatureTemplates() as $file) {
    $templates[$file] = sanitizeTemplateHtml(loadSignatureTemplate($file));
}

// ---------------------------------------------------------------------
// 3. LIST: SEARCH AND PAGES (own signatures only)
// ---------------------------------------------------------------------
$search = cleanText($_GET['search'] ?? '', 100);
$limit = 25;

$whereSQL = 'WHERE user_id = :uid';
$params = [':uid' => $user_id];
if ($search !== '') {
    $whereSQL .= " AND (name LIKE :search ESCAPE '\\' OR email LIKE :search ESCAPE '\\' OR role LIKE :search ESCAPE '\\')";
    // LIKE wildcards in the search text are matched literally.
    $params[':search'] = '%' . addcslashes($search, '%_\\') . '%';
}

/** Binds the list parameters (user ID, search text) to a statement. */
$bindList = static function (SQLite3Stmt $stmt) use ($params): SQLite3Stmt {
    foreach ($params as $key => $val) {
        $stmt->bindValue($key, $val, is_int($val) ? SQLITE3_INTEGER : SQLITE3_TEXT);
    }
    return $stmt;
};

$totalSignatures = (int)$bindList($db->prepare("SELECT COUNT(*) FROM user_signatures $whereSQL"))
    ->execute()->fetchArray(SQLITE3_NUM)[0];
$totalPages = max(1, (int)ceil($totalSignatures / $limit));
$page = max(1, min($totalPages, (int)($_GET['page'] ?? 1)));

$stmt = $bindList($db->prepare("SELECT * FROM user_signatures $whereSQL ORDER BY created_at DESC, id DESC LIMIT :limit OFFSET :offset"));
$stmt->bindValue(':limit', $limit, SQLITE3_INTEGER);
$stmt->bindValue(':offset', ($page - 1) * $limit, SQLITE3_INTEGER);
$result = $stmt->execute();
$signatures = [];
while ($row = $result->fetchArray(SQLITE3_ASSOC)) {
    $signatures[] = $row;
}

/** Link to another page of the list (keeps the search). */
$pageUrl = static function (int $p) use ($search): string {
    return 'generator.php?' . http_build_query(['search' => $search, 'page' => $p], '', '&', PHP_QUERY_RFC3986);
};

// Settings of js/generator.js (JSON data block, never executed).
$pageConfig = [
    'templates' => $templates,
    'company'   => companyFields(),
    'required'  => ['role' => signatureFieldRequired('role'), 'phone' => signatureFieldRequired('phone')],
    // Copy of the form kept in this browser tab, one per account: a second
    // person signing in in the same tab never sees it (it is also removed on
    // logout, see js/nav.js).
    'storageKey' => 'subsig-form:generator:' . $user_id,
    // The server refilled the form (after a save): its values win over the copy.
    'refilled'  => $refilled,
    'labels'    => ['mobile' => t('Mobile Number'), 'custom' => customFieldLabel()],
    'i18n'      => [
        'templateMissing' => t('Template not found!'),
        'yourName'        => t('Your Name'),
        'jobTitle'        => t('Job Title'),
        'copied'          => t('Signature copied - paste it into the signature settings of your mail program.'),
        'copyFailed'      => t('The signature could not be copied. Please use the HTML code instead.'),
        'htmlCopied'      => t('HTML Copied!'),
        'htmlCopyFailed'  => t('Could not copy HTML code. Please copy manually.'),
    ],
];

$optionalHint = ' <span class="optional-hint">(' . et('optional') . ')</span>';
?>
<!DOCTYPE html>
<html lang="<?= e(currentLang()) ?>" dir="<?= e(langDir()) ?>">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title><?= et('Signature Generator') ?></title>
<?= i18nHead() ?>
<script src="<?= e(assetUrl('js/theme.js')) ?>"></script>
<link rel="stylesheet" href="<?= e(assetUrl('css/theme.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/style.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/all.min.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/signatures.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/generator.css')) ?>">
<?= csrfMeta() ?>
</head>
<body>

<?php include __DIR__ . '/includes/sidebar.php'; ?>

<main class="main-content">
    <header class="page-header">
        <h2><?= et('Signature Generator') ?></h2>
        <p><?= et('Create and manage your email signatures.') ?></p>
    </header>

    <?= flashAlerts($message, $errorMessage) ?>

    <section class="card" id="create-form">
        <div class="card-header">
            <h3><i class="far fa-edit" aria-hidden="true"></i> <?= et('New Signature') ?></h3>
        </div>

        <form action="generator.php" method="POST" id="signatureForm" data-unsaved-warning>
            <?= csrfField() ?>

            <div class="split-editor-container">
                <div class="form-column">
                    <div class="form-group">
                        <label for="inp_template"><?= et('Template') ?></label>
                        <select name="template" id="inp_template" required>
                            <?php foreach (array_keys($templates) as $file): ?>
                            <option value="<?= e($file) ?>"<?= $file === $selectedTemplate ? ' selected' : '' ?>><?= e(templateDisplayName($file)) ?></option>
                            <?php endforeach; ?>
                        </select>
                    </div>

                    <div class="form-group">
                        <label for="inp_name"><?= et('Full Name') ?></label>
                        <input type="text" id="inp_name" name="name" required maxlength="100"
                               value="<?= e($form['name']) ?>" placeholder="<?= et('e.g. Sarah Smith') ?>">
                    </div>

                    <div class="form-group">
                        <label for="inp_role"><?= et('Job Title / Position') ?><?= signatureFieldRequired('role') ? '' : $optionalHint ?></label>
                        <input type="text" id="inp_role" name="role" maxlength="100"<?= signatureFieldRequired('role') ? ' required' : '' ?>
                               value="<?= e($form['role']) ?>" placeholder="<?= et('e.g. CEO') ?>">
                    </div>

                    <div class="form-group">
                        <label for="inp_email"><?= et('Email Address') ?></label>
                        <input type="email" id="inp_email" name="email" required maxlength="254"
                               value="<?= e($form['email']) ?>" placeholder="sarah@company.com"<?= $ownAddressOnly ? ' readonly aria-describedby="emailOwnHint"' : '' ?>>
                        <?php if ($ownAddressOnly): ?>
                        <span class="form-hint" id="emailOwnHint"><?= $ownAddress !== ''
                            ? et('Signatures use the email address of your account.')
                            : et('Your account has no email address, so you can only use signatures that an administrator prepared. Please ask an administrator to add your address.') ?></span>
                        <?php endif; ?>
                    </div>

                    <div class="form-group">
                        <label for="inp_phone"><?= et('Phone Number') ?><?= signatureFieldRequired('phone') ? '' : $optionalHint ?></label>
                        <input type="tel" id="inp_phone" name="phone" maxlength="30"<?= signatureFieldRequired('phone') ? ' required' : '' ?>
                               value="<?= e($form['phone']) ?>" placeholder="+49 123 456789">
                    </div>

                    <?php // Optional fields are folded away; open when one of them already has a value. ?>
                    <details class="more-fields" id="moreFields"<?= ($form['mobile'] !== '' || $form['custom'] !== '') ? ' open' : '' ?>>
                        <summary>
                            <span class="mf-title"><?= et('More fields') ?><?= $optionalHint ?></span>
                            <span class="mf-status" id="mfStatus"></span>
                            <span class="mf-pill" id="mfPill" hidden title="<?= et('Used by the selected template') ?>"><i class="fas fa-file-code" aria-hidden="true"></i> <?= et('Used by the selected template') ?></span>
                            <i class="fas fa-chevron-down mf-chevron" aria-hidden="true"></i>
                        </summary>
                        <div class="mf-body">
                            <div class="form-group">
                                <label for="inp_mobile"><?= et('Mobile Number') ?></label>
                                <input type="tel" id="inp_mobile" name="mobile" maxlength="30"
                                       value="<?= e($form['mobile']) ?>" placeholder="+49 170 1234567">
                            </div>
                            <div class="form-group">
                                <label for="inp_custom"><?= e(customFieldLabel()) ?></label>
                                <input type="text" id="inp_custom" name="custom" maxlength="<?= (int)SIGNATURE_CUSTOM_MAX ?>"
                                       value="<?= e($form['custom']) ?>" aria-describedby="inp_custom_hint">
                                <div class="field-hint" id="inp_custom_hint"><?= et('Shown where the template uses {{CUSTOM}}.') ?></div>
                            </div>
                        </div>
                    </details>

                    <div class="form-actions">
                        <button type="submit" name="action" value="save" class="btn btn-primary">
                            <i class="fas fa-save" aria-hidden="true"></i> <?= et('Save Signature') ?>
                        </button>
                        <button type="button" id="btn-copy-rich" class="btn btn-secondary" title="<?= et('Copies the signature as formatted text, ready to paste into the signature settings of Outlook, Outlook on the web or Gmail.') ?>">
                            <i class="fas fa-copy" aria-hidden="true"></i> <?= et('Copy signature') ?>
                        </button>
                        <button type="button" id="btn-copy" class="btn btn-secondary">
                            <i class="fas fa-code" aria-hidden="true"></i> <span class="btn-label"><?= et('Copy HTML Code') ?></span>
                        </button>
                    </div>
                </div>

                <div class="preview-column">
                    <div class="live-preview-box">
                        <div class="live-preview-inner">
                            <div class="preview-header"><i class="fas fa-eye" aria-hidden="true"></i> <?= et('Live Preview') ?></div>
                            <div class="preview-paper">
                                <div id="live-render-area" aria-live="polite"></div>
                            </div>
                            <div class="preview-note"><?= et('Updates automatically as you type') ?></div>
                        </div>
                    </div>
                </div>
            </div>
        </form>
    </section>

    <section class="card">
        <div class="card-header">
            <h3><?= et('My Signatures ({count})', ['count' => $totalSignatures]) ?></h3>
            <div class="header-actions">
                <?php if ($totalSignatures > 0): ?>
                <a href="download_all.php" class="btn btn-sm btn-success"><i class="fas fa-file-archive" aria-hidden="true"></i> ZIP</a>
                <?php if ($search === ''): ?>
                <button type="button" class="btn btn-sm btn-danger" data-post="generator.php"
                        data-params="<?= e(json_encode(['action' => 'delete_all'])) ?>"
                        data-confirm="<?= et('Delete ALL signatures?') ?>"><i class="fas fa-trash-alt" aria-hidden="true"></i> <?= et('Delete All') ?></button>
                <?php endif; ?>
                <?php endif; ?>
            </div>
        </div>

        <div class="search-bar-container">
            <form method="GET" action="generator.php" class="search-form" role="search">
                <input type="text" name="search" class="search-input" placeholder="<?= et('Search...') ?>" value="<?= e($search) ?>" aria-label="<?= et('Search...') ?>">
                <button type="submit" class="btn btn-primary" title="<?= et('Search') ?>" aria-label="<?= et('Search') ?>"><i class="fas fa-search" aria-hidden="true"></i></button>
                <?php if ($search !== ''): ?><a href="generator.php" class="btn btn-secondary"><?= et('Clear') ?></a><?php endif; ?>
            </form>
        </div>

        <div class="signature-list">
            <?php if (!$signatures): ?>
            <div class="empty-state">
                <i class="fas fa-folder-open empty-icon" aria-hidden="true"></i>
                <p><?= $search !== '' ? et('No results found.') : et('No signatures generated yet.') ?></p>
            </div>
            <?php endif; ?>

            <?php foreach ($signatures as $sig): ?>
            <?php
            $id = (int)$sig['id'];
            $html = renderStoredSignature($sig);
            ?>
            <div class="signature-item gen-item">
                <div class="gen-item-row">
                    <div class="sig-details">
                        <h4><?= e($sig['name']) ?><?php if ((int)($sig['is_active'] ?? 1) === 0): ?> <span class="inactive-badge" title="<?= et('Inactive signatures are kept but not handed to the agents or to Gmail.') ?>"><?= et('Inactive') ?></span><?php endif; ?></h4>
                        <p class="gen-item-meta"><?= e($sig['role']) ?> &bull; <?= e($sig['email']) ?></p>
                    </div>

                    <div class="sig-actions">
                        <?php if ($html !== ''): ?>
                        <?= jsonDataBlock('sig-html-' . $id, $html) ?>
                        <button type="button" class="btn btn-sm btn-secondary" data-preview-id="<?= $id ?>" title="<?= et('Preview') ?>" aria-label="<?= et('Preview') ?>"><i class="fas fa-eye" aria-hidden="true"></i></button>
                        <button type="button" class="btn btn-sm btn-secondary" data-copy-id="<?= $id ?>" title="<?= et('Copy signature') ?>" aria-label="<?= et('Copy signature') ?>"><i class="fas fa-copy" aria-hidden="true"></i></button>
                        <?php endif; ?>
                        <a href="download.php?id=<?= $id ?>" class="btn btn-sm btn-primary" title="<?= et('Download') ?>" aria-label="<?= et('Download') ?>"><i class="fas fa-download" aria-hidden="true"></i></a>
                        <button type="button" class="btn btn-sm btn-danger" data-post="generator.php"
                                data-params="<?= e(json_encode(['action' => 'delete', 'id' => (string)$id])) ?>"
                                data-confirm="<?= et('Delete?') ?>" title="<?= et('Delete') ?>" aria-label="<?= et('Delete') ?>"><i class="fas fa-trash" aria-hidden="true"></i></button>
                    </div>
                </div>
            </div>
            <?php endforeach; ?>
        </div>

        <?php if ($totalPages > 1): ?>
        <nav class="pagination" aria-label="<?= et('Pagination') ?>">
            <?php if ($page > 1): ?>
            <a href="<?= e($pageUrl($page - 1)) ?>" class="page-link" aria-label="<?= et('Previous page') ?>">&laquo;</a>
            <?php else: ?>
            <span class="page-link disabled" aria-hidden="true">&laquo;</span>
            <?php endif; ?>
            <?php for ($i = max(1, $page - 2), $end = min($totalPages, $page + 2); $i <= $end; $i++): ?>
            <a href="<?= e($pageUrl($i)) ?>" class="page-link<?= $i === $page ? ' active' : '' ?>"<?= $i === $page ? ' aria-current="page"' : '' ?>><?= $i ?></a>
            <?php endfor; ?>
            <?php if ($page < $totalPages): ?>
            <a href="<?= e($pageUrl($page + 1)) ?>" class="page-link" aria-label="<?= et('Next page') ?>">&raquo;</a>
            <?php else: ?>
            <span class="page-link disabled" aria-hidden="true">&raquo;</span>
            <?php endif; ?>
        </nav>
        <?php endif; ?>
    </section>
</main>

<div id="previewModal" class="modal-overlay" role="dialog" aria-modal="true" aria-labelledby="previewModalTitle">
    <div class="modal-box">
        <div class="modal-header">
            <h3 id="previewModalTitle"><?= et('Signature Preview') ?></h3>
            <button type="button" class="close-modal-btn" id="modalCloseX" aria-label="<?= et('Close') ?>">&times;</button>
        </div>
        <div class="modal-body">
            <iframe id="modalFrame" class="modal-iframe" sandbox="" referrerpolicy="no-referrer" title="<?= et('Signature Preview') ?>"></iframe>
        </div>
        <div class="modal-footer">
            <button type="button" class="btn btn-sm btn-secondary" id="modalCloseBtn"><?= et('Close') ?></button>
        </div>
    </div>
</div>

<?= jsonDataBlock('generatorConfig', $pageConfig) ?>
<script src="<?= e(assetUrl('js/alerts.js')) ?>"></script>
<script src="<?= e(assetUrl('js/post-action.js')) ?>"></script>
<script src="<?= e(assetUrl('js/safe-html.js')) ?>"></script>
<script src="<?= e(assetUrl('js/copy-signature.js')) ?>"></script>
<script src="<?= e(assetUrl('js/generator.js')) ?>"></script>
</body>
</html>
