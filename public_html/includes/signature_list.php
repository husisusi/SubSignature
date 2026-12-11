<?php
/**
 * Building blocks of the "All Signatures" page (all_signatures.php): the filter
 * query string, data loaders for tags and agent reports, the JSON answer of the
 * signature viewer and the markup of one list row.
 *
 * All SQL uses bound parameters; ORDER BY parts come from a fixed whitelist in
 * the page. Every value printed into HTML goes through e() / et(), every value
 * handed to the browser script goes into a JSON data block (never executed).
 */

if (!defined('SUBSIG_BOOTSTRAPPED')) {
    http_response_code(404);
    exit;
}

/** Query string that carries the complete filter state (only non-default values). */
function sigQuery(array $f, array $override = []): string
{
    $f = array_merge($f, $override);
    $q = ['user_id' => (string)$f['user_id']];
    foreach (['search', 'template', 'source', 'tag', 'status'] as $k) {
        if ((string)$f[$k] !== '') {
            $q[$k] = (string)$f[$k];
        }
    }
    if ($f['sort'] !== 'newest') {
        $q['sort'] = $f['sort'];
    }
    return http_build_query($q, '', '&', PHP_QUERY_RFC3986);
}

/** Normalised source of a signature row: manual, csv or ldap. */
function signatureSource(array $sig): string
{
    $source = (string)($sig['source'] ?? '');
    return in_array($source, ['ldap', 'csv'], true) ? $source : 'manual';
}

function sourceLabel(?string $source): string
{
    if ($source === 'ldap') {
        return t('LDAP import');
    }
    if ($source === 'csv') {
        return t('CSV import');
    }
    return t('Manual');
}

/** Binds named parameters (integers as INTEGER, everything else as TEXT). */
function bindStatementParams(SQLite3Stmt $st, array $params): void
{
    foreach ($params as $k => $v) {
        $st->bindValue($k, $v, is_int($v) ? SQLITE3_INTEGER : SQLITE3_TEXT);
    }
}

/** IDs of the given signature rows (positive integers only). */
function signatureIds(array $signatures): array
{
    return array_values(array_filter(array_map(static function ($s) { return (int)$s['id']; }, $signatures)));
}

/** Tags of the given signatures: [signature_id => [[id,name,color], ...]] */
function loadSignatureTags(SQLite3 $db, array $signatures): array
{
    $ids = signatureIds($signatures);
    if (!$ids) {
        return [];
    }
    $marks = implode(',', array_fill(0, count($ids), '?'));
    $st = $db->prepare("SELECT m.signature_id, t.id, t.name, t.color FROM signature_tag_map m
                        JOIN signature_tags t ON t.id = m.tag_id
                        WHERE m.signature_id IN ($marks) ORDER BY t.name COLLATE NOCASE");
    foreach ($ids as $i => $id) {
        $st->bindValue($i + 1, $id, SQLITE3_INTEGER);
    }
    $res = $st->execute();
    $map = [];
    while ($r = $res->fetchArray(SQLITE3_ASSOC)) {
        $map[(int)$r['signature_id']][] = $r;
    }
    return $map;
}

/**
 * Agent device reports of the given signatures, limited to the retention
 * window: [signature_id => [row, row, ...]] (one row per device).
 */
function loadSignatureDeviceStatus(SQLite3 $db, array $signatures): array
{
    $ids = signatureIds($signatures);
    if (!$ids) {
        return [];
    }
    $marks = implode(',', array_fill(0, count($ids), '?'));
    $st = $db->prepare("SELECT * FROM signature_device_status
                        WHERE signature_id IN ($marks) AND synced_at >= datetime('now', ?)");
    foreach ($ids as $i => $id) {
        $st->bindValue($i + 1, $id, SQLITE3_INTEGER);
    }
    $st->bindValue(count($ids) + 1, '-' . statusDeviceRetentionDays($db) . ' days', SQLITE3_TEXT);
    $res = $st->execute();
    $map = [];
    while ($r = $res->fetchArray(SQLITE3_ASSOC)) {
        $map[(int)$r['signature_id']][] = $r;
    }
    return $map;
}

/** Report time of a device as "Y-m-d H:i UTC" (or the stored text if it cannot be parsed). */
function deviceReportTime(array $dev): string
{
    $ts = strtotime($dev['synced_at'] . ' UTC');
    return $ts ? gmdate('Y-m-d H:i', $ts) . ' UTC' : (string)$dev['synced_at'];
}

/**
 * Sync summary of one signature (see summarizeSyncStatus()). An inactive
 * signature is not handed to the clients any more: its badge says so instead
 * of "out of date"; the device reports stay visible in the details dialog.
 */
function signatureSyncSummary(array $sig, string $html, array $deviceRows, int $freshnessHours): array
{
    $sync = summarizeSyncStatus($deviceRows, hash('sha256', $html), $sig['updated_at'] ?? null, $freshnessHours);
    if ((int)($sig['is_active'] ?? 1) === 0) {
        $sync['level'] = 'grey';
        $sync['label'] = t('Inactive - not synced');
    }
    return $sync;
}

/**
 * Data of the sync details dialog for one signature. Plain values only; the
 * script inserts them with textContent.
 */
function syncDetailsData(string $name, array $sync): array
{
    $data = ['name' => $name, 'level' => $sync['level'], 'label' => $sync['label'], 'devices' => []];
    foreach ($sync['devices'] as $dev) {
        $data['devices'][] = [
            'device'  => $dev['device_id'],
            'state'   => $dev['state'],
            'label'   => $dev['label'],
            'time'    => deviceReportTime($dev),
            'version' => $dev['agent_version'],
            'message' => $dev['message'],
        ];
    }
    return $data;
}

/** Tooltip of the sync badge: one line per device, most recent report first. */
function syncTooltip(array $sync): string
{
    $lines = [$sync['label']];
    if (!$sync['devices']) {
        $lines[] = t('No agent has reported syncing this signature yet.');
    }
    foreach ($sync['devices'] as $dev) {
        $line = t('{device}: {state}, last report {time}', [
            'device' => $dev['device_id'],
            'state'  => $dev['label'],
            'time'   => deviceReportTime($dev),
        ]);
        if ($dev['agent_version'] !== '') {
            $line .= ' (' . t('agent {version}', ['version' => $dev['agent_version']]) . ')';
        }
        if ($dev['message'] !== '') {
            $line .= ' - ' . $dev['message'];
        }
        $lines[] = $line;
    }
    return implode("\n", $lines);
}

/** Sends a JSON answer of the signature viewer and stops. */
function viewerJson(array $data, int $status = 200): void
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    // HEX flags: the answer can never be interpreted as markup even if a
    // browser ignored the content type.
    echo json_encode($data, JSON_PAGE_FLAGS);
    exit;
}

/**
 * Prints one row of the signature list.
 *
 * @param array $tags       tags of this signature ([id, name, color] rows)
 * @param bool  $showOwner  show the owner's user name (list of all users)
 */
function renderSignatureRow(array $sig, array $f, array $tags, bool $showOwner, array $deviceRows, int $freshnessHours): void
{
    // Final, sanitised HTML of the signature; the preview fetches it on demand
    // through the viewer request, here it only feeds the sync hash.
    $html = renderStoredSignature($sig);
    $id = (int)$sig['id'];
    $source = signatureSource($sig);
    $active = (int)($sig['is_active'] ?? 1) !== 0;
    $sync = signatureSyncSummary($sig, $html, $deviceRows, $freshnessHours);
    $postUrl = 'all_signatures.php?' . sigQuery($f);

    // Data for the edit dialog and the sync details, in one JSON data block per
    // row (never interpreted as HTML or script; the HEX flags keep "</script" in
    // a field from ending the block).
    $rowData = [
        'edit' => [
            'id'       => $id,
            'name'     => (string)$sig['name'],
            'role'     => (string)$sig['role'],
            'email'    => (string)$sig['email'],
            'phone'    => (string)$sig['phone'],
            'mobile'   => (string)($sig['mobile'] ?? ''),
            'custom'   => (string)($sig['custom'] ?? ''),
            'template' => resolveTemplateName((string)($sig['template'] ?? '')),
            'source'   => $source,
            'tagIds'   => array_map(static function ($t) { return (int)$t['id']; }, $tags),
        ],
        'sync' => syncDetailsData((string)$sig['name'], $sync),
    ];
    $toggle = $active
        ? ['active' => '0', 'icon' => 'fa-toggle-on', 'class' => '', 'title' => t('Active - click to deactivate'), 'label' => t('Deactivate'),
           'confirm' => t('Deactivate this signature? The agents and Gmail no longer receive it; the signature already installed is normally left unchanged.')]
        : ['active' => '1', 'icon' => 'fa-toggle-off', 'class' => ' is-off', 'title' => t('Inactive - click to activate'), 'label' => t('Activate'), 'confirm' => ''];
    ?>
    <?= jsonDataBlock('sig-data-' . $id, $rowData) ?>
    <div class="signature-item sig-row<?= $active ? '' : ' sig-inactive' ?>">
        <div class="sig-row-select">
            <input type="checkbox" class="sig-checkbox" value="<?= $id ?>" aria-label="<?= et('Select') ?>: <?= e($sig['name']) ?>">
        </div>
        <div class="sig-row-main">
            <div class="sig-details">
                <div class="sig-title">
                    <h4><?= e($sig['name']) ?></h4>
                    <?php if (!$active): ?>
                    <span class="inactive-badge" title="<?= et('Inactive signatures are kept but not handed to the agents or to Gmail.') ?>"><i class="fas fa-circle-pause" aria-hidden="true"></i> <?= et('Inactive') ?></span>
                    <?php endif; ?>
                    <?php if ($showOwner && !empty($sig['username'])): ?>
                    <span class="owner-badge"><i class="fas fa-user" aria-hidden="true"></i> <?= e($sig['username']) ?></span>
                    <?php endif; ?>
                    <button type="button" class="sync-badge sync-<?= e($sync['level']) ?>" data-sync-id="<?= $id ?>" title="<?= e(syncTooltip($sync)) ?>">
                        <span class="sync-dot"></span><?= e($sync['label']) ?>
                    </button>
                    <?php foreach ($tags as $tg): ?>
                    <a class="sig-tag tag-c-<?= e(normalizeTagColor($tg['color'])) ?>" href="all_signatures.php?<?= e(sigQuery($f, ['tag' => (string)(int)$tg['id']])) ?>" title="<?= et('Filter by this tag') ?>"><?= e($tg['name']) ?></a>
                    <?php endforeach; ?>
                </div>
                <p><?= e($sig['role']) ?> &bull; <?= e($sig['email']) ?></p>
                <p class="sig-meta">
                    <i class="far fa-clock" aria-hidden="true"></i> <?= e(date('M d, Y', strtotime((string)$sig['created_at']) ?: time())) ?>
                    &bull; <a class="meta-chip" href="all_signatures.php?<?= e(sigQuery($f, ['template' => (string)$sig['template']])) ?>" title="<?= e($sig['template']) ?>"><i class="fas fa-file-code" aria-hidden="true"></i> <?= e(templateDisplayName((string)$sig['template'])) ?></a>
                    <a class="meta-chip" href="all_signatures.php?<?= e(sigQuery($f, ['source' => $source])) ?>"><?= e(sourceLabel($source)) ?></a>
                </p>
            </div>

            <div class="sig-actions">
                <?php if ($html !== ''): ?>
                <button type="button" class="btn btn-sm btn-secondary" data-sv-open="<?= $id ?>" title="<?= et('Preview') ?>" aria-label="<?= et('Preview') ?>"><i class="fas fa-eye" aria-hidden="true"></i></button>
                <?php endif; ?>
                <a href="download.php?id=<?= $id ?>" class="btn btn-sm btn-primary" title="<?= et('Download') ?>" aria-label="<?= et('Download') ?>"><i class="fas fa-download" aria-hidden="true"></i></a>
                <button type="button" class="btn btn-sm btn-secondary" data-edit-id="<?= $id ?>" title="<?= et('Edit') ?>" aria-label="<?= et('Edit') ?>"><i class="fas fa-pen" aria-hidden="true"></i></button>
                <button type="button" class="btn btn-sm btn-secondary btn-active-toggle<?= $toggle['class'] ?>"
                        data-post="<?= e($postUrl) ?>" data-params="<?= e(json_encode(['action' => 'set_active', 'id' => (string)$id, 'active' => $toggle['active']])) ?>"
                        <?php if ($toggle['confirm'] !== ''): ?>data-confirm="<?= e($toggle['confirm']) ?>"<?php endif; ?>
                        title="<?= e($toggle['title']) ?>" aria-label="<?= e($toggle['label']) ?>"><i class="fas <?= $toggle['icon'] ?>" aria-hidden="true"></i></button>
                <button type="button" class="btn btn-sm btn-danger" data-post="<?= e($postUrl) ?>" data-params="<?= e(json_encode(['action' => 'delete_one', 'id' => (string)$id])) ?>"
                        data-confirm="<?= et('Delete?') ?>" title="<?= et('Delete') ?>" aria-label="<?= et('Delete') ?>"><i class="fas fa-trash" aria-hidden="true"></i></button>
            </div>
        </div>
    </div>
    <?php
}
