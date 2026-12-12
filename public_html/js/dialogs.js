/**
 * dialogs.js - simple dialogs without inline handlers (strict CSP).
 *
 *   <button data-dialog-open="importModal">          opens the dialog #importModal
 *   <div id="importModal" class="modal-overlay" hidden> ... <button data-dialog-close> ... </div>
 *
 * A dialog closes with its close buttons, a click on the dark backdrop or the
 * Escape key; the focus returns to the button that opened it. Pages can use
 * window.SubSigDialogs.open(id) / close(id) and listen for "subsig-dialog-close".
 *
 * Also: rows that open and close with a toggle button (rename rows):
 *   <button data-rename-toggle="rename-3" aria-expanded="false">  <tr id="rename-3" hidden>
 * Only one of these rows is open at a time.
 */
(function () {
    'use strict';

    var opener = null;

    function open(id) {
        var dialog = document.getElementById(id);
        if (!dialog) { return; }
        opener = document.activeElement;
        dialog.hidden = false;
        dialog.classList.add('active');
        var focus = dialog.querySelector('[data-dialog-focus], input:not([type=hidden]), button:not([data-dialog-close]), [data-dialog-close]');
        if (focus) { focus.focus(); }
    }

    function close(dialog) {
        if (!dialog || dialog.hidden) { return; }
        dialog.hidden = true;
        dialog.classList.remove('active');
        dialog.dispatchEvent(new CustomEvent('subsig-dialog-close', { bubbles: true }));
        if (opener && typeof opener.focus === 'function') { opener.focus(); }
        opener = null;
    }

    function openDialogs() {
        return Array.prototype.filter.call(document.querySelectorAll('.modal-overlay'), function (d) { return !d.hidden; });
    }

    document.addEventListener('click', function (event) {
        var openBtn = event.target.closest('[data-dialog-open]');
        if (openBtn) {
            event.preventDefault();
            open(openBtn.getAttribute('data-dialog-open'));
            return;
        }
        var closeBtn = event.target.closest('[data-dialog-close]');
        if (closeBtn) {
            close(closeBtn.closest('.modal-overlay'));
            return;
        }
        if (event.target.classList && event.target.classList.contains('modal-overlay')) {
            close(event.target); // click on the backdrop
            return;
        }
        var toggle = event.target.closest('[data-rename-toggle]');
        if (toggle) {
            var row = document.getElementById(toggle.getAttribute('data-rename-toggle'));
            if (!row) { return; }
            var show = row.hidden;
            Array.prototype.forEach.call(document.querySelectorAll('.rename-row'), function (r) { r.hidden = true; });
            Array.prototype.forEach.call(document.querySelectorAll('[data-rename-toggle]'), function (b) {
                if (b.hasAttribute('aria-expanded')) { b.setAttribute('aria-expanded', 'false'); }
            });
            row.hidden = !show;
            if (show) {
                var button = document.querySelector('[data-rename-toggle="' + row.id + '"][aria-expanded]');
                if (button) { button.setAttribute('aria-expanded', 'true'); }
                var input = row.querySelector('input[type=text]');
                if (input) { input.focus(); input.select(); }
            }
        }
    });

    document.addEventListener('keydown', function (event) {
        if (event.key !== 'Escape') { return; }
        var shown = openDialogs();
        if (shown.length) { close(shown[shown.length - 1]); }
    });

    window.SubSigDialogs = {
        open: open,
        close: function (id) { close(document.getElementById(id)); }
    };
})();
