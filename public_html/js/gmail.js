/**
 * gmail.js - behaviour of the Gmail connector page (admin_gmail.php).
 *
 * "Test connection" and "Synchronise now" can take a while (Google is asked
 * for every mailbox). While the request runs, the button shows a spinner and
 * the text of the form's data-busy attribute, and it cannot be pressed twice.
 * The question before a synchronisation is asked by js/post-action.js
 * (data-confirm); when it is answered with "Cancel" the form is not sent and
 * nothing changes here. No inline handlers: the page runs under a CSP without
 * 'unsafe-inline'.
 */
(function () {
    'use strict';

    var forms = document.querySelectorAll('form[data-busy]');
    var busy = [];

    Array.prototype.forEach.call(forms, function (form) {
        form.addEventListener('submit', function (event) {
            var button = event.submitter || form.querySelector('button[type=submit]');
            if (!button || button.disabled) { return; }
            var icon = button.querySelector('i');
            var label = button.querySelector('.btn-label');
            busy.push({ button: button, icon: icon, iconClass: icon ? icon.className : '', label: label, text: label ? label.textContent : '' });
            if (icon) { icon.className = 'fas fa-spinner fa-spin'; }
            if (label) { label.textContent = form.getAttribute('data-busy') || label.textContent; }
            button.setAttribute('aria-busy', 'true');
            // Disabled only after the browser has collected the form data.
            window.setTimeout(function () { button.disabled = true; }, 0);
        });
    });

    // Coming back with the browser's Back button may show the page from its
    // cache: the buttons must work again.
    window.addEventListener('pageshow', function (event) {
        if (!event.persisted) { return; }
        busy.forEach(function (b) {
            b.button.disabled = false;
            b.button.removeAttribute('aria-busy');
            if (b.icon) { b.icon.className = b.iconClass; }
            if (b.label) { b.label.textContent = b.text; }
        });
        busy = [];
    });
})();
