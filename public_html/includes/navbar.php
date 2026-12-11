<?php
// Sidebar navigation: brand and the grouped, collapsible menu.
// Included by includes/sidebar.php inside a function, so nothing here leaks
// into the page's variables.
//
// Showing or hiding a link is presentation only: every page checks the
// permissions itself on the server (requireLogin / requireStaff / requireAdmin).

// Only as part of a page: never served on its own (defence in depth, the web
// server configuration already blocks includes/).
if (!defined('SUBSIG_BOOTSTRAPPED')) {
    http_response_code(404);
    exit;
}

$navCurrentPage = basename((string)($_SERVER['PHP_SELF'] ?? ''));

// One level of groups. 'pages' = the pages on which an item counts as active
// (several pages of one section, see subsigSectionTabs() in includes/sidebar.php).
$navGroups = [
    [
        'id'    => 'signatures',
        'label' => t('Signatures'),
        'show'  => true,
        'items' => [
            ['href' => 'generator.php', 'icon' => 'fas fa-pen-nib', 'label' => t('Generator'),
             'pages' => ['generator.php']],
            ['href' => 'all_signatures.php', 'icon' => 'fas fa-signature', 'label' => t('All Signatures'),
             'pages' => ['all_signatures.php']],
            ['href' => 'csv_import.php', 'icon' => 'fas fa-right-left', 'label' => t('Import & Export'),
             'pages' => ['csv_import.php', 'process_import.php', 'admin_ldap.php', 'export_signatures.php']],
        ],
    ],
    [
        'id'    => 'templates',
        'label' => t('Design'),
        'show'  => isStaff(),
        'items' => [
            ['href' => 'admin_templates.php', 'icon' => 'fas fa-layer-group', 'label' => t('Templates'),
             'pages' => ['admin_templates.php', 'template_editor.php', 'backup_templates.php']],
            ['href' => 'admin_images.php', 'icon' => 'fas fa-images', 'label' => t('Images'),
             'pages' => ['admin_images.php']],
        ],
    ],
    [
        'id'    => 'distribution',
        'label' => t('Distribution'),
        'show'  => isStaff(),
        'items' => [
            ['href' => 'admin_api.php', 'icon' => 'fas fa-plug', 'label' => t('API Tokens'),
             'pages' => ['admin_api.php']],
            ['href' => 'admin_gmail.php', 'icon' => 'fab fa-google', 'label' => t('Gmail'),
             'pages' => ['admin_gmail.php'], 'admin' => true],
        ],
    ],
    [
        'id'    => 'system',
        'label' => t('System'),
        'show'  => isAdmin(),
        'items' => [
            ['href' => 'admin_users.php', 'icon' => 'fas fa-users', 'label' => t('Users'),
             'pages' => ['admin_users.php', 'register.php']],
            ['href' => 'admin_config.php', 'icon' => 'fas fa-cog', 'label' => t('Settings'),
             'pages' => ['admin_config.php']],
            ['href' => 'admin_logs.php', 'icon' => 'fas fa-history', 'label' => t('System Logs'),
             'pages' => ['admin_logs.php']],
        ],
    ],
];
?>
<div class="sidebar-top">
    <button type="button" class="nav-mobile-toggle" aria-expanded="false" aria-controls="appNav"
            aria-label="<?= et('Menu') ?>" title="<?= et('Menu') ?>">
        <i class="fas fa-bars" aria-hidden="true"></i>
    </button>
    <a href="generator.php" class="brand">
        <img src="img/subsig.svg" alt="SubSignature Logo" class="brand-logo">
        <span class="brand-text">
            <span class="brand-name">SubSignature</span>
            <span class="brand-by">by Husisusi</span>
        </span>
    </a>
</div>

<nav class="nav-menu" id="appNav" aria-label="<?= et('Main navigation') ?>">
<?php foreach ($navGroups as $navGroup): ?>
    <?php
    if (!$navGroup['show']) {
        continue;
    }
    $navItems = [];
    foreach ($navGroup['items'] as $navItem) {
        if (!empty($navItem['admin']) && !isAdmin()) {
            continue;
        }
        if (!is_file(APP_ROOT . '/' . $navItem['href'])) {
            continue;
        }
        $navItems[] = $navItem;
    }
    if (!$navItems) {
        continue;
    }
    $navGroupActive = false;
    foreach ($navItems as $navItem) {
        if (in_array($navCurrentPage, $navItem['pages'], true)) {
            $navGroupActive = true;
        }
    }
    $navGroupId = 'nav-group-' . $navGroup['id'];
    ?>
    <div class="nav-group<?= $navGroupActive ? ' has-active is-open' : '' ?>" data-group="<?= e($navGroup['id']) ?>">
        <button type="button" class="nav-group-toggle" id="<?= e($navGroupId) ?>-label"
                aria-expanded="true" aria-controls="<?= e($navGroupId) ?>">
            <span class="nav-group-title"><?= e($navGroup['label']) ?></span>
            <i class="fas fa-chevron-down nav-group-chevron" aria-hidden="true"></i>
        </button>
        <div class="nav-group-items" id="<?= e($navGroupId) ?>" role="group" aria-labelledby="<?= e($navGroupId) ?>-label">
            <?php foreach ($navItems as $navItem): ?>
                <?php $navActive = in_array($navCurrentPage, $navItem['pages'], true); ?>
                <a href="<?= e($navItem['href']) ?>" class="nav-link<?= $navActive ? ' active' : '' ?>"<?= $navActive ? ' aria-current="page"' : '' ?> data-label="<?= e($navItem['label']) ?>">
                    <i class="<?= e($navItem['icon']) ?>" aria-hidden="true"></i>
                    <span class="nav-text"><?= e($navItem['label']) ?></span>
                </a>
            <?php endforeach; ?>
        </div>
    </div>
<?php endforeach; ?>
</nav>
