/**
 * generator.js - behaviour of the signature generator (generator.php).
 *
 *  - live preview of the form with the selected template
 *  - folded optional fields with a short summary of what is filled in
 *  - a copy of the form kept in this browser tab (one copy per account)
 *  - preview dialog, "Copy signature" and "Copy HTML code"
 *
 * Settings, templates and texts come from the JSON block #generatorConfig.
 * Typed values are HTML-escaped by SafeHtml.fill and the result is sanitised
 * again before it is shown. No inline handlers: the page runs under a CSP
 * without 'unsafe-inline'.
 */
(function () {
    'use strict';

    var cfgEl = document.getElementById('generatorConfig');
    var cfg = {};
    try { cfg = JSON.parse(cfgEl ? cfgEl.textContent : '{}') || {}; } catch (e) { cfg = {}; }
    var i18n = cfg.i18n || {};
    var templates = cfg.templates || {};
    var company = cfg.company || {};
    var required = cfg.required || {};
    var labels = cfg.labels || {};

    function text(key) { return typeof i18n[key] === 'string' ? i18n[key] : ''; }
    function has(obj, key) { return Object.prototype.hasOwnProperty.call(obj, key); }
    function $(id) { return document.getElementById(id); }

    var FIELDS = ['name', 'role', 'email', 'phone', 'mobile', 'custom'];
    var inputs = {};
    FIELDS.concat(['template']).forEach(function (f) { inputs[f] = $('inp_' + f); });
    var form = $('signatureForm');
    var renderArea = $('live-render-area');
    var moreFields = $('moreFields');
    var mfStatus = $('mfStatus');
    var mfPill = $('mfPill');
    if (!form || !renderArea || !inputs.template || !window.SafeHtml) { return; }

    function value(f) { return inputs[f] ? inputs[f].value : ''; }
    function digits(s) { return s.replace(/[^0-9+]/g, ''); }

    // ------------------------------------------------------------------
    // Live preview
    // ------------------------------------------------------------------
    function currentTemplate() {
        var name = inputs.template.value;
        return has(templates, name) && typeof templates[name] === 'string' ? templates[name] : null;
    }

    function render() {
        var template = currentTemplate();
        if (template === null) {
            renderArea.textContent = text('templateMissing');
            updateMoreFields();
            return;
        }
        // Required fields show sample text while still empty; optional ones stay
        // empty, so the preview shows how the template leaves them out
        // ({{#MOBILE}} / {{#CUSTOM}} sections).
        var phone = value('phone') || (required.phone ? '+1 234 567 890' : '');
        var html = SafeHtml.fill(template, {
            NAME: value('name') || text('yourName'),
            ROLE: value('role') || (required.role ? text('jobTitle') : ''),
            EMAIL: value('email') || 'email@example.com',
            PHONE: phone,
            PHONE_CLEAN: digits(phone),
            MOBILE: value('mobile'),
            MOBILE_CLEAN: digits(value('mobile')),
            CUSTOM: value('custom'),
            COMPANY: String(company.company || ''),
            WEBSITE: String(company.website || ''),
            ADDRESS: String(company.address || ''),
            DISCLAIMER: String(company.disclaimer || '')
        });
        renderArea.innerHTML = SafeHtml.sanitize(html);
        updateMoreFields();
    }

    // The closed "More fields" bar shows what is filled in, and a hint when the
    // selected template uses one of the fields.
    function updateMoreFields() {
        if (!mfStatus || !mfPill) { return; }
        var filled = [];
        var mobile = value('mobile').trim();
        var custom = value('custom').trim();
        if (mobile !== '') { filled.push(String(labels.mobile || '') + ': ' + mobile); }
        if (custom !== '') { filled.push(String(labels.custom || '') + ': ' + custom); }
        mfStatus.textContent = filled.join(' · ');
        mfPill.hidden = filled.length > 0 || !/\{\{[#^]?(MOBILE|MOBILE_CLEAN|CUSTOM)\}\}/.test(currentTemplate() || '');
    }

    // ------------------------------------------------------------------
    // Copy of the form in this browser tab (sessionStorage)
    // ------------------------------------------------------------------
    // One key per account ("subsig-form:generator:<user id>"), so another person
    // signing in in the same tab never gets this copy; js/nav.js removes all
    // "subsig-form:" keys on logout. Older versions used one shared key.
    var storageKey = typeof cfg.storageKey === 'string' && cfg.storageKey.indexOf('subsig-form:') === 0 ? cfg.storageKey : '';

    function storage() {
        try { return window.sessionStorage; } catch (e) { return null; }
    }

    function saveCopy() {
        var store = storage();
        if (!store || !storageKey) { return; }
        var data = {};
        FIELDS.forEach(function (f) { data[f] = value(f); });
        try { store.setItem(storageKey, JSON.stringify(data)); } catch (e) { /* storage full or blocked */ }
    }

    function restoreCopy() {
        var store = storage();
        if (!store) { return; }
        try { store.removeItem('sig_form_data'); } catch (e) { /* ignore */ }
        // After a save the server refilled the form: its values win.
        if (!storageKey || cfg.refilled) { return; }
        var data = null;
        try { data = JSON.parse(store.getItem(storageKey) || 'null'); } catch (e) { data = null; }
        if (!data || typeof data !== 'object') { return; }
        // Name, role, email and phone only when the copy has a value (the account
        // defaults stay otherwise); the optional fields as they were. The template
        // is not restored: the administrator's default comes first.
        // A read-only field (the own address of a user, set by the server) is never overwritten.
        ['name', 'role', 'email', 'phone'].forEach(function (f) {
            if (typeof data[f] === 'string' && data[f] !== '' && inputs[f] && !inputs[f].readOnly) { inputs[f].value = data[f]; }
        });
        ['mobile', 'custom'].forEach(function (f) {
            if (typeof data[f] === 'string' && inputs[f]) { inputs[f].value = data[f]; }
        });
        if (moreFields && (value('mobile') !== '' || value('custom') !== '')) { moreFields.open = true; }
    }

    // ------------------------------------------------------------------
    // Preview dialog of a saved signature
    // ------------------------------------------------------------------
    var modal = $('previewModal');
    var modalFrame = $('modalFrame');
    // Reset styles for the sandboxed frame, so the signature looks as in a mail.
    var FRAME_RESET = '<style>' +
        'body{margin:0;padding:20px;font-family:Arial,Helvetica,sans-serif;background-color:#ffffff;color:#000000}' +
        'p{margin:0;padding:0;line-height:1.4}table{border-collapse:collapse;border-spacing:0}' +
        'td{padding:0;vertical-align:top}a{text-decoration:none;color:inherit}' +
        '</style>';

    /** Rendered HTML of a saved signature (JSON data block of its row), sanitised. */
    function savedHtml(id) {
        var el = $('sig-html-' + String(parseInt(id, 10)));
        if (!el) { return null; }
        try {
            var html = JSON.parse(el.textContent);
            return typeof html === 'string' ? SafeHtml.sanitize(html) : null;
        } catch (e) { return null; }
    }

    function openModal(id) {
        var html = savedHtml(id);
        if (html === null || !modal) { return; }
        modalFrame.srcdoc = FRAME_RESET + html;
        modal.style.display = 'flex';
        $('modalCloseX').focus();
    }

    function closeModal() {
        if (!modal || modal.style.display !== 'flex') { return; }
        modal.style.display = 'none';
        modalFrame.srcdoc = '';
    }

    // ------------------------------------------------------------------
    // Copying
    // ------------------------------------------------------------------
    var copyTexts = { ok: text('copied'), failed: text('copyFailed') };

    /** Copies plain text; the asynchronous clipboard first, the old way as fallback. */
    function copyText(value) {
        function fallback() {
            var helper = document.createElement('textarea');
            helper.value = value;
            helper.setAttribute('readonly', '');
            helper.className = 'copy-helper';
            document.body.appendChild(helper);
            helper.select();
            var ok = false;
            try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
            document.body.removeChild(helper);
            return ok ? Promise.resolve() : Promise.reject(new Error('copy'));
        }
        if (navigator.clipboard && window.isSecureContext) {
            return navigator.clipboard.writeText(value).catch(fallback);
        }
        return fallback();
    }

    function copyHtmlCode(btn) {
        var code = renderArea.innerHTML.trim();
        copyText(code).then(function () {
            var icon = btn.querySelector('i');
            var label = btn.querySelector('.btn-label');
            var before = label ? label.textContent : '';
            if (icon) { icon.className = 'fas fa-check'; }
            if (label) { label.textContent = text('htmlCopied'); }
            window.setTimeout(function () {
                if (icon) { icon.className = 'fas fa-code'; }
                if (label) { label.textContent = before; }
            }, 2000);
        }, function () {
            if (window.SubSigAlert) { window.SubSigAlert.show('error', text('htmlCopyFailed')); }
        });
    }

    // ------------------------------------------------------------------
    // Events
    // ------------------------------------------------------------------
    Object.keys(inputs).forEach(function (f) {
        if (!inputs[f]) { return; }
        inputs[f].addEventListener('input', render);
        inputs[f].addEventListener('change', render);
    });
    form.addEventListener('input', saveCopy);

    document.addEventListener('click', function (event) {
        if (modal && event.target === modal) { closeModal(); return; }
        var el = event.target.closest('[data-preview-id], [data-copy-id], #modalCloseX, #modalCloseBtn, #btn-copy-rich, #btn-copy');
        if (!el) { return; }
        if (el.hasAttribute('data-preview-id')) {
            openModal(el.getAttribute('data-preview-id'));
        } else if (el.hasAttribute('data-copy-id')) {
            var html = savedHtml(el.getAttribute('data-copy-id'));
            if (html !== null && window.SubSigCopy) { window.SubSigCopy.copySignature(html, el, copyTexts); }
        } else if (el.id === 'btn-copy-rich') {
            if (window.SubSigCopy) { window.SubSigCopy.copySignature(renderArea.innerHTML, el, copyTexts); }
        } else if (el.id === 'btn-copy') {
            copyHtmlCode(el);
        } else {
            closeModal();
        }
    });

    document.addEventListener('keydown', function (event) {
        if (event.key === 'Escape') { closeModal(); }
    });

    restoreCopy();
    render();
})();
