<?php
/**
 * Shared page frame: the sidebar (brand, navigation, user menu) and the tab bars
 * of pages that belong to one section.
 *
 * Usage on a page:   <?php include __DIR__ . '/includes/sidebar.php'; ?>
 *                    <?= subsigSectionTabs('templates') ?>   (below the page header)
 *
 * This file only changes the presentation. Showing or hiding a link is never a
 * permission check: every page checks the rights itself on the server.
 * Behaviour (collapsing, user menu, mobile menu) lives in js/nav.js; it works
 * without inline scripts and stores only layout choices in localStorage.
 */

// Only as part of a page: never served on its own (defence in depth, the web
// server configuration already blocks includes/).
if (!defined('SUBSIG_BOOTSTRAPPED')) {
    http_response_code(404);
    exit;
}

if (!function_exists('subsigRenderSidebar')) {

    /** Renders the complete <aside> sidebar. */
    function subsigRenderSidebar(): void
    {
        $username = (string)($_SESSION['username'] ?? '');
        $initial  = function_exists('mb_substr') ? mb_strtoupper(mb_substr($username, 0, 1, 'UTF-8'), 'UTF-8') : strtoupper(substr($username, 0, 1));
        $page     = basename((string)($_SERVER['PHP_SELF'] ?? ''));
        $accountPages = ['profile.php', 'change_password.php', 'about.php'];
        ?>
<script src="<?= e(assetUrl('js/unsaved.js')) ?>"></script>
<aside class="sidebar" id="appSidebar"
       data-label-collapse="<?= et('Collapse menu') ?>" data-label-expand="<?= et('Expand menu') ?>">
    <?php include __DIR__ . '/navbar.php'; ?>

    <div class="sidebar-footer">
        <div class="user-menu">
            <div class="user-menu-panel" id="userMenuPanel">
                <div class="user-menu-head" aria-hidden="true">
                    <span class="user-name"><?= e($username) ?></span>
                    <span class="user-role"><?= eRoleLabel() ?></span>
                </div>
                <a href="profile.php" class="user-menu-link<?= $page === 'profile.php' ? ' active' : '' ?>"<?= $page === 'profile.php' ? ' aria-current="page"' : '' ?>>
                    <i class="fas fa-user-cog" aria-hidden="true"></i> <span><?= et('Profile') ?></span>
                </a>
                <a href="change_password.php" class="user-menu-link<?= $page === 'change_password.php' ? ' active' : '' ?>"<?= $page === 'change_password.php' ? ' aria-current="page"' : '' ?>>
                    <i class="fas fa-key" aria-hidden="true"></i> <span><?= et('Change Password') ?></span>
                </a>
                <a href="about.php" class="user-menu-link<?= $page === 'about.php' ? ' active' : '' ?>"<?= $page === 'about.php' ? ' aria-current="page"' : '' ?>>
                    <i class="fas fa-info-circle" aria-hidden="true"></i> <span><?= et('About') ?></span>
                </a>
                <div class="user-menu-section">
                    <span class="user-menu-label"><?= et('Language') ?></span>
                    <?= langSwitcher() ?>
                </div>
                <div class="user-menu-section">
                    <span class="user-menu-label"><?= et('Colour theme') ?></span>
                    <div class="theme-switch-slot" data-theme-slot></div>
                </div>
                <a href="logout.php" class="btn-logout"><i class="fas fa-sign-out-alt" aria-hidden="true"></i> <span><?= et('Sign Out') ?></span></a>
            </div>
            <button type="button" class="user-menu-toggle<?= in_array($page, $accountPages, true) ? ' active' : '' ?>"
                    aria-expanded="false" aria-controls="userMenuPanel" title="<?= et('Account') ?>">
                <span class="avatar" aria-hidden="true"><?= e($initial) ?></span>
                <span class="user-info">
                    <span class="user-name"><?= e($username) ?></span>
                    <span class="user-role"><?= eRoleLabel() ?></span>
                </span>
                <span class="sr-only"><?= et('Account') ?></span>
                <i class="fas fa-chevron-up user-menu-chevron" aria-hidden="true"></i>
            </button>
        </div>
        <div class="sidebar-meta">
            <a href="about.php" class="sidebar-version" title="<?= et('About') ?>">v<?= e(APP_VERSION) ?></a>
            <button type="button" class="sidebar-collapse-toggle" aria-controls="appSidebar" aria-expanded="true"
                    aria-label="<?= et('Collapse menu') ?>" title="<?= et('Collapse menu') ?>">
                <i class="fas fa-angles-left" aria-hidden="true"></i>
            </button>
        </div>
    </div>
</aside>
<script src="<?= e(assetUrl('js/nav.js')) ?>" defer></script>
        <?php
    }

    /**
     * Tab bar for the pages of one section (several pages, one menu entry).
     * Only links: the pages and their URLs stay as they are. Tabs the current
     * user may not open are not shown (the pages check this themselves anyway).
     */
    function subsigSectionTabs(string $section): string
    {
        $sections = [
            'templates' => [
                'label' => t('Templates'),
                'tabs'  => [
                    ['href' => 'admin_templates.php',  'icon' => 'fas fa-layer-group', 'label' => t('Overview'), 'pages' => ['admin_templates.php']],
                    ['href' => 'template_editor.php',  'icon' => 'fas fa-code',        'label' => t('Editor'),   'pages' => ['template_editor.php']],
                    ['href' => 'backup_templates.php', 'icon' => 'fas fa-file-zipper', 'label' => t('Backup'),   'pages' => ['backup_templates.php']],
                ],
            ],
            'transfer' => [
                'label' => t('Import & Export'),
                'tabs'  => [
                    ['href' => 'csv_import.php',        'icon' => 'fas fa-file-csv',    'label' => t('CSV Import'),  'pages' => ['csv_import.php', 'process_import.php']],
                    ['href' => 'admin_ldap.php',        'icon' => 'fas fa-sitemap',     'label' => t('LDAP Import'), 'pages' => ['admin_ldap.php'], 'staff' => true],
                    ['href' => 'export_signatures.php', 'icon' => 'fas fa-file-export', 'label' => t('Export'),      'pages' => ['export_signatures.php']],
                ],
            ],
        ];
        if (!isset($sections[$section])) {
            return '';
        }
        $page = basename((string)($_SERVER['PHP_SELF'] ?? ''));
        $html = '<nav class="section-tabs" aria-label="' . e($sections[$section]['label']) . '">';
        foreach ($sections[$section]['tabs'] as $tab) {
            if (!empty($tab['staff']) && !isStaff()) {
                continue;
            }
            if (!is_file(APP_ROOT . '/' . $tab['href'])) {
                continue;
            }
            $active = in_array($page, $tab['pages'], true);
            $html .= '<a href="' . e($tab['href']) . '" class="section-tab' . ($active ? ' active' : '') . '"'
                   . ($active ? ' aria-current="page"' : '') . '>'
                   . '<i class="' . e($tab['icon']) . '" aria-hidden="true"></i> <span>' . e($tab['label']) . '</span></a>';
        }
        return $html . '</nav>';
    }
}

subsigRenderSidebar();
