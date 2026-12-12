/**
 * login.js - login page (index.php).
 *
 * While the sign-in runs, the button shows a spinner and cannot be pressed
 * twice; it works again after 5 seconds (slow server) or when the page comes
 * back from the browser's cache. Show / hide of the password is
 * js/password-tools.js. No inline handlers (strict CSP).
 */
(function () {
    'use strict';

    var form = document.getElementById('loginForm');
    var button = document.getElementById('loginBtn');
    if (!form || !button) { return; }

    var cfgEl = document.getElementById('passwordToolsConfig');
    var busyText = '';
    try { busyText = (JSON.parse(cfgEl ? cfgEl.textContent : '{}').i18n || {}).busy || ''; } catch (e) { busyText = ''; }

    var icon = button.querySelector('i');
    var label = button.querySelector('.btn-label');
    var idle = { icon: icon ? icon.className : '', text: label ? label.textContent : '' };
    var timer = 0;

    function reset() {
        window.clearTimeout(timer);
        button.disabled = false;
        button.removeAttribute('aria-busy');
        if (icon) { icon.className = idle.icon; }
        if (label) { label.textContent = idle.text; }
    }

    form.addEventListener('submit', function () {
        if (button.disabled) { return; }
        if (icon) { icon.className = 'fas fa-spinner fa-spin'; }
        if (label && busyText) { label.textContent = busyText; }
        button.setAttribute('aria-busy', 'true');
        // Disabled only after the browser has collected the form data.
        window.setTimeout(function () { button.disabled = true; }, 0);
        timer = window.setTimeout(reset, 5000);
    });

    window.addEventListener('pageshow', function (event) {
        if (event.persisted) { reset(); }
    });
})();
