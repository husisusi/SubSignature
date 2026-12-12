/**
 * users.js - user management (admin_users.php).
 *
 * The "new password" and "role" buttons of a row carry the user's id, name and
 * role as data attributes. Before js/dialogs.js opens the dialog, they are
 * copied into its fields: the name as textContent, id and role as values -
 * never as markup. No inline handlers (strict CSP).
 */
(function () {
    'use strict';

    document.addEventListener('click', function (event) {
        var button = event.target.closest('[data-user-dialog]');
        if (!button) { return; }
        var dialog = document.getElementById(button.getAttribute('data-user-dialog'));
        if (!dialog) { return; }
        Array.prototype.forEach.call(dialog.querySelectorAll('[data-user-field]'), function (field) {
            var value = button.getAttribute('data-user-' + field.getAttribute('data-user-field')) || '';
            if (field.tagName === 'INPUT' || field.tagName === 'SELECT') {
                field.value = value;
            } else {
                field.textContent = value;
            }
        });
        var password = dialog.querySelector('input[name=new_password]');
        if (password) { password.value = ''; }
    });
})();
