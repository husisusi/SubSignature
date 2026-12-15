<?php
/**
 * Settings finder for the Settings page (admin_config.php): a search box and
 * quick links to every place where SubSignature is configured.
 *
 * Only links (a directory), no settings are read or changed here; each target
 * page checks the permissions itself. Filtering happens in the browser
 * (js/settings-search.js) on the texts rendered below.
 */

// Only as part of a page: never served on its own (defence in depth, the web
// server configuration already blocks includes/).
if (!defined('SUBSIG_BOOTSTRAPPED')) {
    http_response_code(404);
    exit;
}

if (!function_exists('subsigSettingsFinder')) {

    function subsigSettingsFinder(): string
    {
        $here = t('Settings');
        // [label, page name, link, icon, extra search words (technical terms, not translated)]
        $entries = [
            [t('General Settings'),             $here, '#cfg-general', 'fas fa-users-cog', ''],
            [t('Active by Default'),            $here, '#cfg-general', 'fas fa-user-check', 'users'],
            [t('Allow Self-Registration'),      $here, '#cfg-general', 'fas fa-user-plus', 'register registration'],
            [t('Default language'),             $here, '#cfg-general', 'fas fa-language', 'language'],
            [t('Agent sync freshness window'),  $here, '#cfg-general', 'fas fa-satellite-dish', 'agent sync'],
            [t('Forget silent devices after'),  $here, '#cfg-general', 'fas fa-laptop', 'devices agent'],
            [t('API request log'),              $here, '#cfg-general', 'fas fa-plug', 'api log'],
            [t('Image hosts for embedding'),    $here, '#cfg-general', 'fas fa-images', 'images hosts csp url'],
            [t('Company details'),              $here, '#cfg-company', 'fas fa-building', 'company'],
            [t('Required fields'),              $here, '#cfg-company', 'fas fa-asterisk', 'required phone role job title'],
            [t('Label of the optional field'),  $here, '#cfg-company', 'fas fa-tag', 'custom {{CUSTOM}}'],
            [t('SMTP Email Server'),            $here, '#cfg-smtp', 'fas fa-envelope', 'smtp mail e-mail'],
            [t('Test Email'),                   $here, '#cfg-smtp', 'fas fa-paper-plane', 'smtp test mail'],
            [t('Email addresses in signatures'), $here, '#cfg-addresses', 'fas fa-at', 'email address own duplicate deactivate'],
            [t('Scheduled LDAP import'),        $here, '#cfg-ldap-schedule', 'fas fa-clock-rotate-left', 'ldap cron schedule automatic sync active directory'],
            [t('System status'),                $here, '#cfg-status', 'fas fa-heart-pulse', 'status health'],
            [t('Connection'),                   t('LDAP Import'), 'admin_ldap.php#ldap-connection', 'fas fa-network-wired', 'ldap ldaps active directory ad server'],
            [t('Search & attribute mapping'),   t('LDAP Import'), 'admin_ldap.php#ldap-mapping', 'fas fa-filter', 'ldap attributes filter'],
            [t('Import options'),               t('LDAP Import'), 'admin_ldap.php#ldap-options', 'fas fa-sliders-h', 'ldap import'],
            [t('Settings'),                     t('Gmail'), 'admin_gmail.php#gmail-settings', 'fab fa-google', 'gmail google workspace domains'],
            [t('Service-account key'),          t('Gmail'), 'admin_gmail.php#gmail-key', 'fas fa-key', 'gmail google json key'],
            [t('API Tokens'),                   t('Distribution'), 'admin_api.php', 'fas fa-plug', 'api token agent outlook thunderbird domino'],
            [t('Create token'),                 t('API Tokens'), 'admin_api.php#api-create', 'fas fa-plus-circle', 'api token'],
            [t('Users'),                        t('System'), 'admin_users.php', 'fas fa-users', 'users roles'],
            [t('Create User'),                  t('Users'), 'register.php', 'fas fa-user-plus', 'user'],
            [t('Templates'),                    t('Design'), 'admin_templates.php', 'fas fa-layer-group', 'templates default'],
            [t('Template Editor'),              t('Templates'), 'template_editor.php', 'fas fa-code', 'templates editor html'],
            [t('Backup'),                       t('Templates'), 'backup_templates.php', 'fas fa-file-zipper', 'backup restore zip'],
            [t('Images'),                       t('Design'), 'admin_images.php', 'fas fa-images', 'images logo upload'],
            [t('Upload Images'),                t('Images'), 'admin_images.php#images-upload', 'fas fa-cloud-upload-alt', 'images upload'],
            [t('System Logs'),                  t('System'), 'admin_logs.php', 'fas fa-history', 'logs audit'],
            [t('Profile'),                      t('Account'), 'profile.php', 'fas fa-user-cog', 'profile'],
            [t('Change Password'),              t('Account'), 'change_password.php', 'fas fa-key', 'password'],
        ];
        $chips = [
            [t('General Settings'),  '#cfg-general', 'fas fa-users-cog'],
            [t('Company details'),   '#cfg-company', 'fas fa-building'],
            [t('SMTP Email Server'), '#cfg-smtp', 'fas fa-envelope'],
            [t('System status'),     '#cfg-status', 'fas fa-heart-pulse'],
            [t('LDAP Import'),       'admin_ldap.php#ldap-connection', 'fas fa-sitemap'],
            [t('Gmail'),             'admin_gmail.php#gmail-settings', 'fab fa-google'],
        ];

        $html  = '<section class="settings-finder" aria-labelledby="settingsFinderTitle">';
        $html .= '<h3 id="settingsFinderTitle" class="sr-only">' . et('Find a setting') . '</h3>';
        $html .= '<div class="settings-search">';
        $html .= '<i class="fas fa-magnifying-glass" aria-hidden="true"></i>';
        $html .= '<label for="settingsSearch" class="sr-only">' . et('Find a setting') . '</label>';
        $html .= '<input type="search" id="settingsSearch" class="settings-search-input" maxlength="60" autocomplete="off" spellcheck="false"'
               . ' placeholder="' . et('Find a setting') . '" aria-controls="settingsResults" aria-describedby="settingsCount">';
        $html .= '</div>';
        $html .= '<nav class="settings-chips" aria-label="' . et('Quick links') . '">';
        foreach ($chips as [$label, $href, $icon]) {
            $html .= '<a class="settings-chip" href="' . e($href) . '"><i class="' . e($icon) . '" aria-hidden="true"></i> ' . e($label) . '</a>';
        }
        $html .= '</nav>';
        $html .= '<ul class="settings-results" id="settingsResults" hidden>';
        foreach ($entries as [$label, $where, $href, $icon, $extra]) {
            $search = $label . ' ' . $where . ' ' . $extra;
            $html .= '<li data-search="' . e($search) . '"><a href="' . e($href) . '">'
                   . '<i class="' . e($icon) . '" aria-hidden="true"></i>'
                   . '<span class="settings-result-label">' . e($label) . '</span>'
                   . '<span class="settings-result-where">' . e($where) . '</span></a></li>';
        }
        $html .= '</ul>';
        $html .= '<p class="settings-count" id="settingsCount" role="status" aria-live="polite" data-none="' . et('No matching setting found.') . '"></p>';
        $html .= '</section>';
        return $html;
    }
}
