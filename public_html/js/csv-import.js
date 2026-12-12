/**
 * csv-import.js - behaviour of the CSV import page (csv_import.php).
 *
 *  - shows the chosen file (name, size) and refuses files above the size limit
 *    before they are uploaded (the server checks again)
 *  - "View Format Guide" shows the expected columns
 *  - the preview button shows that the file is being processed
 *
 * Settings and texts come from the JSON block #csvImportConfig. Every text is
 * inserted with textContent. No inline handlers (strict CSP).
 */
(function () {
    'use strict';

    var cfg = {};
    try { cfg = JSON.parse((document.getElementById('csvImportConfig') || {}).textContent || '{}') || {}; } catch (e) { cfg = {}; }
    var i18n = cfg.i18n || {};
    var maxBytes = Number(cfg.maxBytes) || 2097152;

    function text(key) { return typeof i18n[key] === 'string' ? i18n[key] : ''; }
    function $(id) { return document.getElementById(id); }

    var form = $('uploadForm');
    var input = $('csv_file');
    var zone = $('dropZone');
    if (!form || !input || !zone) { return; }

    function showChosen(file) {
        $('uploadContent').hidden = !!file;
        $('fileInfo').hidden = !file;
        zone.classList.toggle('has-file', !!file);
        if (file) {
            $('fileNameDisplay').textContent = file.name;
            $('fileSizeDisplay').textContent = (file.size / 1024).toFixed(1) + ' KB';
        }
    }

    input.addEventListener('change', function () {
        var file = input.files && input.files[0];
        if (file && file.size > maxBytes) {
            if (window.SubSigAlert) { window.SubSigAlert.show('error', text('tooLarge')); }
            input.value = '';
            file = null;
        }
        showChosen(file || null);
    });

    // Drag & drop: highlight the area while a file is dragged over it.
    ['dragenter', 'dragover'].forEach(function (type) {
        zone.addEventListener(type, function () { zone.classList.add('dragover'); });
    });
    ['dragleave', 'drop'].forEach(function (type) {
        zone.addEventListener(type, function () { zone.classList.remove('dragover'); });
    });

    // The preview button shows a spinner while the file is uploaded and checked.
    form.addEventListener('submit', function (event) {
        var button = event.submitter || form.querySelector('button.btn-primary[type=submit]');
        if (!input.files || input.files.length === 0 || !button) { return; }
        var icon = button.querySelector('i');
        var label = button.querySelector('.btn-label');
        if (icon) { icon.className = 'fas fa-spinner fa-spin'; }
        if (label) { label.textContent = text('processing'); }
        // Disabled only after the browser has collected the form data.
        window.setTimeout(function () { button.disabled = true; }, 0);
    });

    var guide = $('btnGuide');
    if (guide) {
        guide.addEventListener('click', function () {
            if (window.SubSigAlert) { window.SubSigAlert.show('info', text('guide')); }
        });
    }
})();
