<?php
/**
 * generate.php - kept for compatibility only.
 *
 * Saving and deleting signatures moved into generator.php. Pages opened before
 * an update may still post here, so POST requests are handed to generator.php
 * (same CSRF check, same ownership rules); everything else goes to the page.
 */
if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    require __DIR__ . '/generator.php';
    exit;
}
header('Location: generator.php');
exit;
