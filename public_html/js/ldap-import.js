/**
 * ldap-import.js - behaviour of the LDAP import page (admin_ldap.php).
 *
 * Settings form:
 *  - choosing a directory type fills the filter and the attribute names
 *  - choosing the encryption switches between the usual ports (636 / 389)
 * Preview:
 *  - selection (all / only new and changed / none), filter, counter
 *  - sortable columns (the selection belongs to the row and survives sorting)
 *  - changing target, template or "apply template" refreshes the preview
 *  - confirmation with the exact numbers before the import
 *
 * Presets and texts come from the JSON block #ldapImportConfig. No HTML strings,
 * no inline handlers (strict CSP). Confirmation of "Delete LDAP configuration"
 * is handled by js/post-action.js (data-confirm on the submit button).
 */
(function () {
    'use strict';

    var cfg = {};
    try { cfg = JSON.parse((document.getElementById('ldapImportConfig') || {}).textContent || '{}') || {}; } catch (e) { cfg = {}; }
    var presets = cfg.presets || {};
    var i18n = cfg.i18n || {};

    function text(key, values) {
        var s = typeof i18n[key] === 'string' ? i18n[key] : '';
        Object.keys(values || {}).forEach(function (name) {
            s = s.split('{' + name + '}').join(String(values[name]));
        });
        return s;
    }
    function $(id) { return document.getElementById(id); }

    // ------------------------------------------------------------------
    // Settings form
    // ------------------------------------------------------------------
    var PRESET_FIELDS = ['user_filter', 'attr_username', 'attr_email', 'attr_name', 'attr_role', 'attr_phone', 'attr_id', 'attr_mobile'];
    var preset = $('preset');
    if (preset) {
        preset.addEventListener('change', function () {
            var p = Object.prototype.hasOwnProperty.call(presets, preset.value) ? presets[preset.value] : null;
            if (!p) { return; }
            PRESET_FIELDS.forEach(function (field) {
                var el = $(field);
                if (el && typeof p[field] === 'string') { el.value = p[field]; }
            });
        });
    }

    var encryption = $('encryption');
    if (encryption) {
        // Typical port per encryption mode (only while the port has the other default).
        encryption.addEventListener('change', function () {
            var port = $('port');
            if (encryption.value === 'ldaps' && port.value === '389') { port.value = '636'; }
            if (encryption.value !== 'ldaps' && port.value === '636') { port.value = '389'; }
        });
    }

    // ------------------------------------------------------------------
    // Preview
    // ------------------------------------------------------------------
    var planForm = $('planForm');
    if (!planForm) { return; }

    var table = $('planTable');
    var tbody = table.tBodies[0];
    var rows = Array.prototype.slice.call(tbody.rows);
    var counter = $('selectedCount');
    var field = $('selectedField');
    var applyBtn = $('applyBtn');
    var picked = { total: 0, create: 0, update: 0, unchanged: 0 };

    function box(row) { return row.querySelector('.row-check'); }

    function refresh() {
        var ids = [];
        picked = { total: 0, create: 0, update: 0, unchanged: 0 };
        rows.forEach(function (row) {
            var c = box(row);
            if (c && c.checked && !c.disabled) {
                ids.push(row.getAttribute('data-idx'));
                var action = row.getAttribute('data-action');
                if (Object.prototype.hasOwnProperty.call(picked, action)) { picked[action]++; }
            }
        });
        picked.total = ids.length;
        field.value = ids.join(',');
        counter.textContent = text('selected', { selected: ids.length, total: rows.length });
        applyBtn.disabled = ids.length === 0; // nothing selected: nothing to import
    }

    planForm.addEventListener('change', function (event) {
        var el = event.target;
        if (el.classList.contains('row-check')) {
            refresh();
        } else if (el.hasAttribute('data-retarget')) {
            // The status column depends on target and template: evaluate again
            // (the stored directory result is used, the directory is not asked).
            refresh();
            var button = $('retargetBtn');
            if (typeof planForm.requestSubmit === 'function' && button) {
                planForm.requestSubmit(button);
            } else if (button) {
                button.click();
            }
        }
    });

    Array.prototype.forEach.call(planForm.querySelectorAll('[data-select]'), function (button) {
        button.addEventListener('click', function () {
            var mode = button.getAttribute('data-select');
            rows.forEach(function (row) {
                var c = box(row);
                if (!c || c.disabled || row.hidden) { return; } // only rows the filter shows
                var action = row.getAttribute('data-action');
                c.checked = mode === 'all' ? true : (mode === 'none' ? false : (action === 'create' || action === 'update'));
            });
            refresh();
        });
    });

    $('planFilter').addEventListener('input', function () {
        var q = this.value.trim().toLowerCase();
        rows.forEach(function (row) {
            row.hidden = q !== '' && (row.getAttribute('data-search') || '').indexOf(q) === -1;
        });
    });

    planForm.addEventListener('submit', refresh);

    // Confirmation with the exact number of signatures that will be imported
    // (rows hidden by the filter are counted too - they are imported as well).
    applyBtn.addEventListener('click', function (event) {
        refresh();
        var message = text('confirm', { count: picked.total }) + '\n\n'
            + text('confirmDetail', { 'new': picked.create, update: picked.update, unchanged: picked.unchanged });
        if (picked.total === 0 || !window.confirm(message)) { event.preventDefault(); }
    });

    // Sortable columns.
    var STATUS_ORDER = { create: 0, update: 1, unchanged: 2, skip: 3 };
    var ARROWS = { none: '⇅', ascending: '▲', descending: '▼' };
    var collator = (window.Intl && Intl.Collator)
        ? new Intl.Collator(document.documentElement.lang || undefined, { numeric: true, sensitivity: 'base' }) : null;

    function cellValue(row, col) {
        if (col === 1) {
            var action = row.getAttribute('data-action');
            return Object.prototype.hasOwnProperty.call(STATUS_ORDER, action) ? STATUS_ORDER[action] : 9;
        }
        return (row.cells[col].textContent || '').trim();
    }

    Array.prototype.forEach.call(table.querySelectorAll('[data-sort-col]'), function (button) {
        button.addEventListener('click', function () {
            var col = parseInt(button.getAttribute('data-sort-col'), 10);
            var th = button.closest('th');
            var dir = th.getAttribute('aria-sort') === 'ascending' ? -1 : 1;
            Array.prototype.forEach.call(table.querySelectorAll('th[data-col]'), function (h) {
                h.setAttribute('aria-sort', 'none');
                h.querySelector('.sort-ind').textContent = ARROWS.none;
            });
            th.setAttribute('aria-sort', dir === 1 ? 'ascending' : 'descending');
            th.querySelector('.sort-ind').textContent = dir === 1 ? ARROWS.ascending : ARROWS.descending;

            var keyed = Array.prototype.slice.call(tbody.rows).map(function (row, i) {
                return { row: row, v: cellValue(row, col), i: i };
            });
            keyed.sort(function (x, y) {
                var c;
                if (typeof x.v === 'number' && typeof y.v === 'number') {
                    c = x.v - y.v;
                } else if (x.v === '' && y.v !== '') {
                    return 1;   // empty values always last
                } else if (y.v === '' && x.v !== '') {
                    return -1;
                } else {
                    c = collator ? collator.compare(String(x.v), String(y.v)) : String(x.v).localeCompare(String(y.v));
                }
                return c !== 0 ? c * dir : x.i - y.i;
            });
            keyed.forEach(function (k) { tbody.appendChild(k.row); });
        });
    });

    refresh();
})();
