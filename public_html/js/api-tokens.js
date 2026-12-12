/**
 * api-tokens.js - behaviour of the API token page (admin_api.php).
 *
 * "Copy token" puts the new token (shown only once) on the clipboard. When the
 * browser refuses, the token is selected so it can be copied by hand. The
 * button stays hidden without JavaScript. Texts come from the JSON block
 * #apiTokensConfig; no inline handlers (the page runs under a CSP without
 * 'unsafe-inline').
 */
(function () {
    'use strict';

    var cfgEl = document.getElementById('apiTokensConfig');
    var cfg = {};
    try { cfg = JSON.parse(cfgEl ? cfgEl.textContent : '{}') || {}; } catch (e) { cfg = {}; }
    var i18n = cfg.i18n || {};
    function text(key) { return typeof i18n[key] === 'string' ? i18n[key] : ''; }

    var token = document.getElementById('newToken');
    var button = document.getElementById('copyToken');
    var status = document.getElementById('copyStatus');
    if (!token || !button) { return; }
    button.hidden = false;

    /** Selects the token text, so Ctrl+C / long press copies it. */
    function selectToken() {
        var range = document.createRange();
        range.selectNodeContents(token);
        var sel = window.getSelection();
        sel.removeAllRanges();
        sel.addRange(range);
    }

    /** The asynchronous clipboard first, the old way as fallback. */
    function copy(value) {
        function fallback() {
            selectToken();
            var ok = false;
            try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
            return ok ? Promise.resolve() : Promise.reject(new Error('copy'));
        }
        if (navigator.clipboard && window.isSecureContext) {
            return navigator.clipboard.writeText(value).catch(fallback);
        }
        return fallback();
    }

    function say(message, isError) {
        if (!status) { return; }
        status.textContent = message;
        status.classList.toggle('copy-status--error', !!isError);
    }

    var timer = 0;
    button.addEventListener('click', function () {
        var icon = button.querySelector('i');
        copy(token.textContent.trim()).then(function () {
            if (icon) { icon.className = 'fas fa-check'; }
            say(text('copied'), false);
            window.clearTimeout(timer);
            timer = window.setTimeout(function () {
                if (icon) { icon.className = 'fas fa-copy'; }
            }, 2500);
        }, function () {
            selectToken();
            say(text('copyFailed'), true);
        });
    });
})();
