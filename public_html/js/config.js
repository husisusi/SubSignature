/**
 * config.js - system configuration (admin_config.php).
 *
 * A switch with data-toggle-section="id" shows the section #id only while it
 * is on (SMTP login: user name and password). The test mail dialog is opened
 * by js/dialogs.js. No inline handlers (strict CSP).
 */
(function () {
    'use strict';

    function sync(box) {
        var section = document.getElementById(box.getAttribute('data-toggle-section'));
        if (section) { section.hidden = !box.checked; }
    }

    Array.prototype.forEach.call(document.querySelectorAll('[data-toggle-section]'), function (box) {
        box.addEventListener('change', function () { sync(box); });
        sync(box);
    });
})();
