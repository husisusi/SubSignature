<?php
/**
 * about.php - version, credits and licences (every signed-in user).
 *
 * Technical details of the server (PHP version, server API) are shown to
 * administrators only: for everyone else they would just be a hint for an
 * attacker. The link to the source code opens without sending this page's
 * address along (rel="noreferrer"). No inline script (CSP_STRICT_SCRIPTS).
 */
define('CSP_STRICT_SCRIPTS', true);
require_once 'includes/config.php';
requireLogin();

$showServer = isAdmin();
$credits = [
    [t('Developed by'), 'Husisusi'],
    [t('License'), t('MIT License')],
    [t('Editor Engine'), 'Jodit (MIT), Ace (BSD)'],
    [t('Email'), 'PHPMailer (LGPL 2.1)'],
    [t('Icons'), t('FontAwesome Free')],
];
?>
<!DOCTYPE html>
<html lang="<?= e(currentLang()) ?>" dir="<?= e(langDir()) ?>">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title><?= et('About') ?> - SubSignature</title>
<?= i18nHead() ?>
<script src="<?= e(assetUrl('js/theme.js')) ?>"></script>
<link rel="stylesheet" href="<?= e(assetUrl('css/theme.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/style.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/all.min.css')) ?>">
<link rel="stylesheet" href="<?= e(assetUrl('css/account.css')) ?>">
</head>
<body>

<?php include __DIR__ . '/includes/sidebar.php'; ?>

<main class="main-content">
    <header class="page-header">
        <h2><?= et('About') ?></h2>
        <p><?= et('System information and credits.') ?></p>
    </header>

    <section class="card">
        <div class="about-hero">
            <img src="img/subsig.svg" alt="" class="about-logo">
            <h1 class="about-title">SubSignature</h1>
            <span class="about-badge"><?= et('Version {version}', ['version' => APP_VERSION]) ?></span>
            <p class="about-intro"><?= et('A secure, self-hosted, and offline-first email signature generator designed for privacy and ease of use.') ?></p>
        </div>

        <div class="feature-grid">
            <div class="feature-item">
                <div class="feature-icon"><i class="fas fa-shield-alt" aria-hidden="true"></i></div>
                <div class="feature-title"><?= et('Security First') ?></div>
                <div class="feature-desc"><?= et('Brute-force protection, rate limiting, and comprehensive audit logs.') ?></div>
            </div>
            <div class="feature-item">
                <div class="feature-icon"><i class="fas fa-wifi" aria-hidden="true"></i></div>
                <div class="feature-title"><?= et('100% Offline') ?></div>
                <div class="feature-desc"><?= et('No external requests to CDNs. Fully GDPR compliant and privacy-focused.') ?></div>
            </div>
            <div class="feature-item">
                <div class="feature-icon"><i class="fas fa-database" aria-hidden="true"></i></div>
                <div class="feature-title"><?= et('SQLite Powered') ?></div>
                <div class="feature-desc"><?= et('Lightweight, file-based database architecture without complex setup.') ?></div>
            </div>
        </div>

        <div class="about-columns">
            <div>
                <h3 class="about-heading"><?= et('System Information') ?></h3>
                <table class="tech-table">
                    <tr><td><?= et('App Version') ?></td><td>v<?= e(APP_VERSION) ?></td></tr>
                    <tr><td><?= et('Release Date') ?></td><td><?= e(APP_RELEASE_DATE) ?></td></tr>
                    <tr><td><?= et('Database') ?></td><td>SQLite3</td></tr>
                    <?php if ($showServer): ?>
                    <tr><td><?= et('PHP Version') ?></td><td><?= e(PHP_VERSION) ?></td></tr>
                    <tr><td><?= et('Server API') ?></td><td><?= e(PHP_SAPI) ?></td></tr>
                    <?php endif; ?>
                </table>
            </div>
            <div>
                <h3 class="about-heading"><?= et('Credits & Licenses') ?></h3>
                <table class="tech-table">
                    <?php foreach ($credits as [$label, $value]): ?>
                    <tr><td><?= e($label) ?></td><td><?= e($value) ?></td></tr>
                    <?php endforeach; ?>
                    <tr>
                        <td><?= et('Source Code') ?></td>
                        <td><a href="https://github.com/husisusi/SubSignature" target="_blank" rel="noopener noreferrer" class="about-link"><?= et('GitHub Repo') ?> <i class="fas fa-external-link-alt" aria-hidden="true"></i></a></td>
                    </tr>
                </table>
            </div>
        </div>

        <div class="about-footer">
            &copy; <?= date('Y') ?> SubSignature. <?= eth('Made with {heart} and PHP.', ['heart' => '<i class="fas fa-heart about-heart" aria-label="' . et('love') . '"></i>']) ?>
        </div>
    </section>
</main>
</body>
</html>
