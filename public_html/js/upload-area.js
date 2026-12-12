/**
 * upload-area.js - file fields shown as a drop area ([data-upload-area]).
 *
 * The (invisible) file field covers the whole area, so clicking or dropping
 * files anywhere on it works natively. This script only shows how many files
 * were chosen and highlights the area while files are dragged over it.
 * Texts come from the JSON block #uploadAreaConfig ({selected}, {choose}).
 */
(function () {
    'use strict';

    var cfg = {};
    try { cfg = JSON.parse((document.getElementById('uploadAreaConfig') || {}).textContent || '{}') || {}; } catch (e) { cfg = {}; }
    var i18n = cfg.i18n || {};

    function showCount(area, input) {
        var label = area.querySelector('.upload-area-text');
        if (!label) { return; }
        var count = input.files ? input.files.length : 0;
        label.textContent = '';
        if (count > 0) {
            var strong = document.createElement('strong');
            strong.textContent = String(count);
            label.appendChild(strong);
            label.appendChild(document.createTextNode(' ' + (i18n.selected || '')));
        } else {
            label.textContent = i18n.choose || '';
        }
        area.classList.toggle('has-files', count > 0);
    }

    Array.prototype.forEach.call(document.querySelectorAll('[data-upload-area]'), function (area) {
        var input = area.querySelector('input[type=file]');
        if (!input) { return; }
        input.addEventListener('change', function () { showCount(area, input); });
        ['dragenter', 'dragover'].forEach(function (type) {
            area.addEventListener(type, function () { area.classList.add('dragover'); });
        });
        ['dragleave', 'drop'].forEach(function (type) {
            area.addEventListener(type, function () { area.classList.remove('dragover'); });
        });
        // Closing the dialog keeps the choice; a reset form shows the hint again.
        if (input.form) {
            input.form.addEventListener('reset', function () { window.setTimeout(function () { showCount(area, input); }, 0); });
        }
    });
})();
