/**
 * export.js - behaviour of the export page (export_signatures.php).
 *
 * Building a ZIP archive can take a moment before the browser starts the
 * download: a short "Generating ZIP Archive..." overlay shows that the click
 * was received. The download itself is a normal link. The user selection sends
 * its form on change through data-autosubmit (js/theme.js).
 */
(function () {
    'use strict';

    var cfg = {};
    try { cfg = JSON.parse((document.getElementById('exportConfig') || {}).textContent || '{}') || {}; } catch (e) { cfg = {}; }
    var i18n = cfg.i18n || {};
    var overlay = document.getElementById('loadingOverlay');
    var label = document.getElementById('loadingText');
    var timer = null;

    function hide() {
        if (overlay) { overlay.hidden = true; }
        if (timer) { window.clearTimeout(timer); timer = null; }
    }

    document.addEventListener('click', function (event) {
        var link = event.target.closest('a[data-zip-download]');
        if (!link || !overlay) { return; }
        if (label && typeof i18n.zip === 'string') { label.textContent = i18n.zip; }
        overlay.hidden = false;
        // The download cannot be followed from the page: hide the overlay after a moment.
        timer = window.setTimeout(hide, 3000);
    });

    // Coming back with the browser's back button: no overlay left over.
    window.addEventListener('pageshow', hide);
})();
