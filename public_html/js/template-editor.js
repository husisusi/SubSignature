/**
 * template-editor.js - behaviour of the template editor (template_editor.php).
 *
 *  - Jodit (WYSIWYG) with Ace as source editor, both from this server only
 *  - placeholder buttons, "hide when empty" tools, template check with "Add rule"
 *  - live preview with sample data (escaped, then sanitised again)
 *  - unsaved-changes tracking (js/unsaved.js), Ctrl+S, switching templates
 *  - the editor is rebuilt when the colour theme changes (keeping its content)
 *
 * Settings and texts come from the JSON block #templateEditorConfig. No inline
 * handlers (strict CSP); text is inserted with textContent.
 * window.SubSigTemplateEditor gives tests and tools access to the editor.
 */
(function () {
    'use strict';

    var cfg = {};
    try { cfg = JSON.parse((document.getElementById('templateEditorConfig') || {}).textContent || '{}') || {}; } catch (e) { cfg = {}; }
    var i18n = cfg.i18n || {};
    var RULES = i18n.rules || {};
    var COMPANY = cfg.company || {};

    function $(id) { return document.getElementById(id); }
    function alertBox(type, text) { if (window.SubSigAlert) { window.SubSigAlert.show(type, text); } }

    var form = $('editorForm');
    var textarea = $('template_content');
    if (!form || !textarea) { return; }

    var editor = null;              // Jodit instance (null while not available)
    var saveFailed = !!cfg.saveFailed;
    var baseline = null;            // state after loading or saving; null until the editor is ready
    var baselineOnInit = true;
    var lastChoice = $('template_selector') ? $('template_selector').value : '';
    var lastDark = null;
    var lastRange = null;           // last selection inside the editor (see applyHideRule)

    // ------------------------------------------------------------------
    // Content and unsaved changes
    // ------------------------------------------------------------------
    function content() { return editor ? editor.value : textarea.value; }
    function setContent(html) {
        if (editor) { editor.value = html; } else { textarea.value = html; }
    }
    function state() { return $('template_name').value + '\u0000' + content(); }
    function isDirty() { return saveFailed || (baseline !== null && state() !== baseline); }
    function updateBadge() {
        var badge = $('unsavedBadge');
        if (badge) { badge.hidden = !isDirty(); }
    }
    function markClean() {
        saveFailed = false;
        baseline = state();
        updateBadge();
    }

    if (window.SubSigUnsaved) { window.SubSigUnsaved.add(form, isDirty); }
    $('template_name').addEventListener('input', updateBadge);

    // ------------------------------------------------------------------
    // Live preview and template check
    // ------------------------------------------------------------------
    var CHECK_KEYS = ['ROLE', 'PHONE', 'MOBILE', 'CUSTOM'].concat(
        ['COMPANY', 'WEBSITE', 'ADDRESS', 'DISCLAIMER'].filter(function (k) { return !COMPANY[k.toLowerCase()]; })
    );

    function updatePreview() {
        var html = content();
        // "Optional fields empty": shows what the "hide when empty" rules leave out.
        var empty = $('previewEmpty').checked;
        // Sample values are escaped by SafeHtml.fill; the result is sanitised again.
        var filled = window.SafeHtml.fill(html, {
            NAME: 'John Doe',
            ROLE: empty ? '' : 'Senior Developer',
            EMAIL: 'john.doe@example.com',
            PHONE: empty ? '' : '+49 89 12345678',
            PHONE_CLEAN: empty ? '' : '+498912345678',
            MOBILE: empty ? '' : '+49 170 1234567',
            MOBILE_CLEAN: empty ? '' : '+491701234567',
            CUSTOM: empty ? '' : String(cfg.customLabel || ''),
            // Company values as configured; sample text while still empty
            COMPANY: COMPANY.company || 'Example Company Ltd.',
            WEBSITE: COMPANY.website || 'https://example.com',
            ADDRESS: COMPANY.address || 'Example Street 1\n12345 Example City',
            DISCLAIMER: COMPANY.disclaimer || 'This email may contain confidential information.'
        });
        $('live_preview').innerHTML = window.SafeHtml.sanitize(filled);
        runTemplateCheck(html);
        updateBadge();
    }

    function runTemplateCheck(html) {
        var box = $('templateCheck');
        var list = $('templateCheckList');
        var issues = window.TemplateRules ? window.TemplateRules.check(html, CHECK_KEYS) : [];
        list.textContent = '';
        issues.forEach(function (issue) {
            var li = document.createElement('li');
            var text = document.createElement('span');
            var parts = String(RULES.warn || '{field}').split('{field}');
            text.appendChild(document.createTextNode(parts[0]));
            var code = document.createElement('code');
            code.textContent = '{{' + issue.key + '}}' + (issue.count > 1 ? ' (' + issue.count + 'x)' : '');
            text.appendChild(code);
            text.appendChild(document.createTextNode(parts.slice(1).join('{field}')));
            var button = document.createElement('button');
            button.type = 'button';
            button.className = 'btn-fix';
            button.setAttribute('data-fix', issue.key);
            var icon = document.createElement('i');
            icon.className = 'fas fa-wand-magic-sparkles';
            icon.setAttribute('aria-hidden', 'true');
            button.appendChild(icon);
            button.appendChild(document.createTextNode(' ' + (RULES.fix || '')));
            li.appendChild(text);
            li.appendChild(button);
            list.appendChild(li);
        });
        box.hidden = issues.length === 0;
    }

    function fixIssue(key) {
        var result = window.TemplateRules.fix(content(), key);
        if (result.mode === 'none') { return; }
        setContent(result.html);
        updatePreview();
        alertBox('success', RULES.done);
    }

    // ------------------------------------------------------------------
    // Editor
    // ------------------------------------------------------------------
    function isDark() { return !!(window.SubSigTheme && window.SubSigTheme.get() === 'dark'); }

    function createEditor() {
        if (typeof window.Jodit === 'undefined') {
            $('editor_warning').hidden = false;
            return;
        }
        lastDark = isDark();
        try {
            editor = window.Jodit.make(textarea, {
                height: 450,
                width: '100%',
                theme: lastDark ? 'dark' : 'default',
                language: String(cfg.language || 'en'),
                // Everything is loaded from this server, never from a CDN: Jodit's
                // defaults would fetch Ace and js-beautify from cdnjs and fonts
                // from Google, so these options pin them or switch them off.
                useAceEditor: true,
                sourceEditor: 'ace',
                sourceEditorCDNUrlsJS: [String(cfg.aceUrl || '')],
                beautifyHTMLCDNUrlsJS: [],
                googleFonts: { url: '' },
                sourceEditorNativeOptions: {
                    theme: lastDark ? 'ace/theme/tomorrow_night' : 'ace/theme/chrome',
                    mode: 'ace/mode/html',
                    showGutter: true,
                    wrap: true
                },
                beautifyHTML: false,
                source: false,
                toolbar: true,
                toolbarButtonSize: 'middle',
                buttons: [
                    'source', '|',
                    'bold', 'italic', 'underline', 'strikethrough', '|',
                    'font', 'fontsize', 'brush', 'paragraph', '|',
                    'ul', 'ol', 'align', '|',
                    'image', 'table', 'link', 'hr', '|',
                    'undo', 'redo', '|',
                    'fullsize', 'preview'
                ],
                allowResizeX: false,
                allowResizeY: true,
                cleanHTML: { fillEmptyParagraph: false, denyTags: 'script,iframe,object,embed' },
                events: {
                    afterInit: function () {
                        updatePreview();
                        // Take the baseline once Jodit has normalised the HTML.
                        window.setTimeout(function () {
                            if (baselineOnInit) {
                                var failed = saveFailed;
                                markClean();
                                saveFailed = failed;
                                updateBadge();
                            }
                            baselineOnInit = false;
                        }, 0);
                    },
                    change: updatePreview
                }
            });
        } catch (err) {
            if (window.console) { window.console.error('Failed to initialize Jodit:', err); }
            $('editor_warning').hidden = false;
        }
    }

    // The editor themes are fixed at creation: rebuild it (keeping the content)
    // when the colour theme changes.
    document.addEventListener('subsig-theme-change', function () {
        var dark = isDark();
        if (dark === lastDark || !editor) { return; }
        var html = editor.value;
        baselineOnInit = !isDirty();
        editor.destruct();
        editor = null;
        textarea.value = html;
        createEditor();
    });

    // Choosing the field in the drop-down moves the focus out of the editor and
    // can drop the text selection there: remember the last one made in the editor.
    document.addEventListener('selectionchange', function () {
        var sel = window.getSelection();
        if (editor && sel && sel.rangeCount && editor.editor.contains(sel.getRangeAt(0).commonAncestorContainer)) {
            lastRange = sel.getRangeAt(0).cloneRange();
        }
    });

    function insertPlaceholder(text) {
        if (editor && editor.selection) {
            editor.selection.insertHTML(text);
        } else {
            textarea.value += text;
            updatePreview();
        }
    }

    function applyHideRule(kind) {
        if (!editor) { return; }
        var key = $('hideField').value;
        // Jodit keeps the selection as hidden markers while the editor has no
        // focus; restore it (this also removes the markers).
        try { if (editor.s && editor.s.restore) { editor.s.restore(); } } catch (e) { /* no saved selection */ }
        var sel = window.getSelection();
        var inEditor = sel && sel.rangeCount && editor.editor.contains(sel.getRangeAt(0).commonAncestorContainer);
        if (!inEditor && lastRange && editor.editor.contains(lastRange.commonAncestorContainer)) {
            sel.removeAllRanges();
            sel.addRange(lastRange);
        }
        var err = kind === 'selection' ? window.TemplateRules.wrapSelection(editor, key)
            : kind === 'block' ? window.TemplateRules.ruleOnBlock(editor, key)
            : window.TemplateRules.removeRule(editor);
        if (err) {
            alertBox('error', RULES[err] || err);
            return;
        }
        editor.synchronizeValues();
        updatePreview();
        alertBox('success', kind === 'remove' ? RULES.removed : RULES.done);
    }

    // ------------------------------------------------------------------
    // Loading another template
    // ------------------------------------------------------------------
    function prettyName(file) {
        return file.replace('signature_', '').replace('.html', '').replace(/_/g, ' ')
            .replace(/\b\w/g, function (c) { return c.toUpperCase(); });
    }

    function loadTemplate(file) {
        var selector = $('template_selector');
        // Switching would throw away the current changes: ask first.
        if (isDirty() && !window.confirm(i18n.discard)) {
            selector.value = lastChoice;
            return;
        }
        if (!file) {
            // "Create new": empty name, starter content, nothing to overwrite.
            $('template_name').value = '';
            $('existing_file').value = '';
            $('saveExistingBtn').disabled = true;
            setContent(String(cfg.starter || ''));
            updatePreview();
            lastChoice = '';
            markClean();
            return;
        }
        fetch('load_template.php?file=' + encodeURIComponent(file), { credentials: 'same-origin' })
            .then(function (response) {
                if (!response.ok) { throw new Error(i18n.loadFailed); }
                return response.text();
            })
            .then(function (html) {
                setContent(html);
                $('template_name').value = prettyName(file);
                $('existing_file').value = file;
                $('saveExistingBtn').disabled = false;
                updatePreview();
                lastChoice = file;
                markClean();
            })
            .catch(function (err) {
                selector.value = lastChoice;
                alertBox('error', String(i18n.loadError || '').replace('{error}', err && err.message ? err.message : String(err)));
            });
    }

    // ------------------------------------------------------------------
    // Events
    // ------------------------------------------------------------------
    $('template_selector').addEventListener('change', function () { loadTemplate(this.value); });
    $('previewEmpty').addEventListener('change', updatePreview);
    $('btnRefreshPreview').addEventListener('click', updatePreview);

    document.addEventListener('click', function (event) {
        var el = event.target.closest('[data-insert], [data-hide-rule], [data-fix], #btnClearEditor, #btnResetEditor');
        if (!el) { return; }
        if (el.hasAttribute('data-insert')) {
            insertPlaceholder(el.getAttribute('data-insert'));
        } else if (el.hasAttribute('data-hide-rule')) {
            applyHideRule(el.getAttribute('data-hide-rule'));
        } else if (el.hasAttribute('data-fix')) {
            fixIssue(el.getAttribute('data-fix'));
        } else if (el.id === 'btnClearEditor') {
            if (window.confirm(i18n.clearAll)) { setContent(''); updatePreview(); }
        } else if (el.id === 'btnResetEditor') {
            setContent(String(cfg.starter || ''));
            updatePreview();
        }
    });

    form.addEventListener('submit', function (event) {
        if (editor) { editor.synchronizeValues(); }
        if (!$('template_name').value.trim()) {
            event.preventDefault();
            alertBox('error', i18n.nameRequired);
        }
    });

    // Ctrl+S / Cmd+S saves (the open file, or creates a new one).
    document.addEventListener('keydown', function (event) {
        if (!(event.ctrlKey || event.metaKey) || event.altKey || (event.key !== 's' && event.key !== 'S')) { return; }
        event.preventDefault();
        var existing = $('saveExistingBtn');
        var button = existing && !existing.disabled ? existing : $('saveNewBtn');
        if (editor) { editor.synchronizeValues(); }
        if (typeof form.requestSubmit === 'function') { form.requestSubmit(button); } else { button.click(); }
    }, true);

    window.SubSigTemplateEditor = {
        editor: function () { return editor; },
        value: content,
        isDirty: isDirty
    };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', createEditor);
    } else {
        createEditor();
    }
})();
