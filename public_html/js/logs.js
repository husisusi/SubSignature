/**
 * logs.js - system logs (admin_logs.php).
 *
 * The tabs are plain links (?tab=...), so every list also opens without
 * JavaScript. Here they switch without reloading: the address is updated
 * (reload and filters keep the list), arrow keys move between the tabs, and
 * the last list is remembered for the next visit. Only the four known names
 * are ever used - a stored value is never put into a selector. No inline
 * handlers (strict CSP).
 */
(function () {
    'use strict';

    var KEY = 'subsig-log-tab';
    var TABS = ['security', 'email', 'login', 'api'];
    var buttons = Array.prototype.slice.call(document.querySelectorAll('[data-log-tab]'));
    if (!buttons.length) { return; }

    // The old version stored the tab under another key and put it into a selector.
    try { localStorage.removeItem('activeLogTab'); } catch (e) { /* storage blocked */ }

    function remember(name) {
        try { localStorage.setItem(KEY, name); } catch (e) { /* storage blocked */ }
    }

    function show(name, focus) {
        if (TABS.indexOf(name) === -1) { return; }
        buttons.forEach(function (button) {
            var on = button.getAttribute('data-log-tab') === name;
            button.classList.toggle('active', on);
            button.setAttribute('aria-selected', on ? 'true' : 'false');
            button.setAttribute('tabindex', on ? '0' : '-1');
            var panel = document.getElementById('tab-' + button.getAttribute('data-log-tab'));
            if (panel) { panel.hidden = !on; }
            if (on && focus) { button.focus(); }
        });
        Array.prototype.forEach.call(document.querySelectorAll('[data-log-tab-field]'), function (field) { field.value = name; });
        if (window.history && history.replaceState && window.URL) {
            var url = new URL(window.location.href);
            url.searchParams.set('tab', name);
            history.replaceState(null, '', url.pathname + url.search + url.hash);
        }
        remember(name);
    }

    buttons.forEach(function (button, index) {
        button.addEventListener('click', function (event) {
            if (event.ctrlKey || event.metaKey || event.shiftKey || event.button !== 0) { return; } // new tab / window
            event.preventDefault();
            show(button.getAttribute('data-log-tab'), false);
        });
        button.addEventListener('keydown', function (event) {
            var next = null;
            var rtl = document.documentElement.getAttribute('dir') === 'rtl';
            if (event.key === 'ArrowRight') { next = rtl ? index - 1 : index + 1; }
            if (event.key === 'ArrowLeft') { next = rtl ? index + 1 : index - 1; }
            if (event.key === 'Home') { next = 0; }
            if (event.key === 'End') { next = buttons.length - 1; }
            if (next === null) { return; }
            event.preventDefault();
            next = (next + buttons.length) % buttons.length;
            show(buttons[next].getAttribute('data-log-tab'), true);
        });
    });

    // No tab in the address: open the list of the last visit.
    var fromUrl = window.URL ? new URL(window.location.href).searchParams.get('tab') : null;
    if (fromUrl === null) {
        var stored = null;
        try { stored = localStorage.getItem(KEY); } catch (e) { stored = null; }
        if (stored && TABS.indexOf(stored) !== -1 && stored !== 'security') { show(stored, false); }
    } else if (TABS.indexOf(fromUrl) !== -1) {
        remember(fromUrl);
    }
})();
