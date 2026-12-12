/**
 * password-tools.js - helpers for password fields (registration, user
 * creation; later also the password pages).
 *
 *   <button type="button" class="toggle-password" data-toggle-password="password">  show / hide
 *   <input id="password" data-strength-meter="pwMeter">                                strength
 *   <div id="pwMeter" class="strength"><div class="strength-meter"><div class="strength-fill"></div></div>
 *        <div class="strength-text"></div></div>
 *   <form data-password-match="password confirm_password">                            same twice
 *
 * The strength is only a hint while typing; the server checks the real rules
 * (validatePasswordPolicy). Texts come from the JSON block #passwordToolsConfig.
 * Nothing is sent anywhere and nothing is stored. No inline handlers (strict CSP).
 */
(function () {
    'use strict';

    var cfgEl = document.getElementById('passwordToolsConfig');
    var cfg = {};
    try { cfg = JSON.parse(cfgEl ? cfgEl.textContent : '{}') || {}; } catch (e) { cfg = {}; }
    var i18n = cfg.i18n || {};
    function text(key) { return typeof i18n[key] === 'string' ? i18n[key] : ''; }

    // ------------------------------------------------------------------
    // Show / hide
    // ------------------------------------------------------------------
    document.addEventListener('click', function (event) {
        var button = event.target.closest('[data-toggle-password]');
        if (!button) { return; }
        var input = document.getElementById(button.getAttribute('data-toggle-password'));
        if (!input) { return; }
        var show = input.type === 'password';
        input.type = show ? 'text' : 'password';
        button.setAttribute('aria-pressed', show ? 'true' : 'false');
        button.setAttribute('aria-label', show ? text('hide') : text('show'));
        button.setAttribute('title', show ? text('hide') : text('show'));
        var icon = button.querySelector('i');
        if (icon) { icon.className = show ? 'fas fa-eye-slash' : 'fas fa-eye'; }
    });

    // ------------------------------------------------------------------
    // Strength
    // ------------------------------------------------------------------
    var LEVELS = ['empty', 'weak', 'weak', 'fair', 'good', 'strong'];

    /** 0 = empty, 1-5: length, both cases, a digit, another character, 12+ characters. */
    function score(value) {
        if (!value) { return 0; }
        var s = 1;
        if (value.length >= 8 && /[a-z]/.test(value) && /[A-Z]/.test(value)) { s++; }
        if (value.length >= 8 && /\d/.test(value)) { s++; }
        if (/[^A-Za-z0-9]/.test(value)) { s++; }
        if (value.length >= 12) { s++; }
        // Below the server rules it can never look better than "weak".
        var policy = value.length >= 8 && /[a-z]/.test(value) && /[A-Z]/.test(value) && /\d/.test(value);
        return policy ? Math.max(s, 3) : Math.min(s, 2);
    }

    function updateMeter(input) {
        var meter = document.getElementById(input.getAttribute('data-strength-meter'));
        if (!meter) { return; }
        var level = LEVELS[score(input.value)];
        meter.setAttribute('data-level', level);
        var label = meter.querySelector('.strength-text');
        if (label) { label.textContent = text(level); }
    }

    Array.prototype.forEach.call(document.querySelectorAll('[data-strength-meter]'), function (input) {
        input.addEventListener('input', function () { updateMeter(input); });
        updateMeter(input);
    });

    // ------------------------------------------------------------------
    // Both entries the same
    // ------------------------------------------------------------------
    Array.prototype.forEach.call(document.querySelectorAll('form[data-password-match]'), function (form) {
        var ids = form.getAttribute('data-password-match').split(/\s+/);
        var first = document.getElementById(ids[0]);
        var second = document.getElementById(ids[1]);
        if (!first || !second) { return; }
        form.addEventListener('submit', function (event) {
            if (first.value === second.value) { return; }
            event.preventDefault();
            event.stopImmediatePropagation();
            if (window.SubSigAlert) { window.SubSigAlert.show('error', text('mismatch')); }
            second.focus();
        });
    });
})();
