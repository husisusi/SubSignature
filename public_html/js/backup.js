/**
 * backup.js - template backup page (backup_templates.php).
 *
 * The browser downloads the ZIP archive without leaving the page, so after
 * "Download" the button shows a spinner for a moment and the dialog closes.
 */
(function () {
    'use strict';

    var form = document.getElementById('downloadForm');
    if (!form) { return; }

    form.addEventListener('submit', function () {
        var icon = form.querySelector('button[type=submit] i');
        if (icon) { icon.className = 'fas fa-spinner fa-spin'; }
        window.setTimeout(function () {
            if (window.SubSigDialogs) { window.SubSigDialogs.close('backupModal'); }
            if (icon) { icon.className = 'fas fa-check'; }
        }, 1500);
    });
})();
