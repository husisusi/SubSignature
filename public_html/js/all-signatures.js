/**
 * all-signatures.js - behaviour of the "All Signatures" page (all_signatures.php).
 *
 *  - selection of rows, bulk bar, "Send / Delete selected", "Delete all"
 *  - edit dialog and sync details dialog (data from the JSON block of each row)
 *  - sending signatures by mail with a live progress log (send_signature.php)
 *  - infinite scroll (next rows as HTML from "?ajax=1&page=N")
 *
 * Settings and texts come from the JSON block #allSignaturesConfig. Every
 * value that originates from the database is inserted with textContent;
 * the only HTML inserted is the row markup the server renders for the list.
 * No inline handlers: the page runs under a CSP without 'unsafe-inline'.
 */
(function () {
    'use strict';

    var cfg = readJson('allSignaturesConfig') || {};
    var i18n = cfg.i18n || {};

    function readJson(id) {
        var el = document.getElementById(id);
        if (!el) { return null; }
        try { return JSON.parse(el.textContent || 'null'); } catch (e) { return null; }
    }

    /** Text with {placeholders} filled in. */
    function text(key, values) {
        var s = typeof i18n[key] === 'string' ? i18n[key] : '';
        Object.keys(values || {}).forEach(function (name) {
            s = s.split('{' + name + '}').join(String(values[name]));
        });
        return s;
    }

    function $(id) { return document.getElementById(id); }

    // ------------------------------------------------------------------
    // Dialogs (edit, sync details, progress)
    // ------------------------------------------------------------------
    function openDialog(dialog) { if (dialog) { dialog.style.display = 'flex'; } }
    function closeDialog(dialog) { if (dialog) { dialog.style.display = 'none'; } }
    function isOpen(dialog) { return !!dialog && dialog.style.display === 'flex'; }

    var editModal = $('editModal');
    var syncModal = $('syncModal');
    var progressModal = $('progressModal');

    document.addEventListener('click', function (event) {
        // Close buttons and a click on the dark backdrop (not for the running mail dialog).
        var closer = event.target.closest('[data-close-modal]');
        if (closer) {
            closeDialog(closer.closest('.modal-overlay'));
            return;
        }
        if (event.target === editModal || event.target === syncModal) {
            closeDialog(event.target);
        }
    });

    document.addEventListener('keydown', function (event) {
        if (event.key !== 'Escape') { return; }
        // The sync details may sit on top of the signature viewer: close that one first.
        if (isOpen(syncModal)) { closeDialog(syncModal); event.stopImmediatePropagation(); return; }
        if (isOpen(editModal)) { closeDialog(editModal); }
    }, true);

    /** Data block of a list row: { edit: {...}, sync: {...} } */
    function rowData(id) {
        return readJson('sig-data-' + String(parseInt(id, 10)));
    }

    // ------------------------------------------------------------------
    // Edit dialog
    // ------------------------------------------------------------------
    function openEdit(id) {
        var data = rowData(id);
        if (!data || !data.edit) { return; }
        var d = data.edit;
        $('edit_id').value = d.id;
        ['name', 'role', 'email', 'phone', 'mobile', 'custom'].forEach(function (field) {
            $('edit_' + field).value = typeof d[field] === 'string' ? d[field] : '';
        });
        var tpl = $('edit_template');
        if (tpl && d.template) { tpl.value = d.template; }
        var tagIds = Array.isArray(d.tagIds) ? d.tagIds : [];
        Array.prototype.forEach.call(document.querySelectorAll('.edit-tag-check'), function (cb) {
            cb.checked = tagIds.indexOf(parseInt(cb.value, 10)) !== -1;
        });
        $('editLdapWarning').hidden = d.source !== 'ldap';
        openDialog(editModal);
        $('edit_name').focus();
    }

    // ------------------------------------------------------------------
    // Sync details (also used by the signature viewer)
    // ------------------------------------------------------------------
    var LEVELS = ['grey', 'green', 'yellow', 'red'];
    var STATE_LEVEL = { current: 'green', outdated: 'yellow', stale: 'yellow', warn: 'yellow', error: 'red' };

    function syncBadge(level, label) {
        var badge = document.createElement('span');
        badge.className = 'sync-badge sync-' + (LEVELS.indexOf(level) !== -1 ? level : 'grey');
        var dot = document.createElement('span');
        dot.className = 'sync-dot';
        badge.appendChild(dot);
        badge.appendChild(document.createTextNode(label || ''));
        return badge;
    }

    function cell(content) {
        var td = document.createElement('td');
        if (typeof content === 'string') { td.textContent = content; } else if (content) { td.appendChild(content); }
        return td;
    }

    function showSyncDetails(d) {
        if (!d || typeof d !== 'object') { return; }
        $('syncModalName').textContent = d.name || '';
        var summary = $('syncModalSummary');
        summary.textContent = '';
        summary.appendChild(syncBadge(d.level, d.label));

        var devices = Array.isArray(d.devices) ? d.devices : [];
        var table = $('syncModalTable');
        var tbody = table.querySelector('tbody');
        tbody.textContent = '';
        $('syncModalEmpty').hidden = devices.length > 0;
        table.hidden = devices.length === 0;
        devices.forEach(function (dev) {
            var tr = document.createElement('tr');
            var state = cell(syncBadge(STATE_LEVEL[dev.state] || 'grey', dev.label));
            if (dev.message) {
                var msg = document.createElement('div');
                msg.className = 'sync-msg';
                msg.textContent = dev.message;
                state.appendChild(msg);
            }
            tr.appendChild(cell(String(dev.device || '')));
            tr.appendChild(state);
            tr.appendChild(cell(String(dev.time || '')));
            tr.appendChild(cell(String(dev.version || '–')));
            tbody.appendChild(tr);
        });
        openDialog(syncModal);
    }
    // The signature viewer (js/signature-viewer.js) opens the same dialog.
    window.showSyncDetails = showSyncDetails;

    // ------------------------------------------------------------------
    // Selection and bulk actions
    // ------------------------------------------------------------------
    function rowBoxes() {
        return Array.prototype.slice.call(document.querySelectorAll('#signatureListContainer .sig-checkbox'));
    }
    function selectedIds() {
        return rowBoxes().filter(function (cb) { return cb.checked; }).map(function (cb) { return cb.value; });
    }

    function setButton(btn, label, enabled) {
        if (!btn) { return; }
        btn.classList.toggle('btn-disabled', !enabled);
        var span = btn.querySelector('.btn-label');
        if (span) { span.textContent = label; }
    }

    function updateSelection() {
        var count = selectedIds().length;
        setButton($('btnSendSelected'), count ? text('sendSelectedN', { count: count }) : text('sendSelected'), count > 0);
        setButton($('btnDeleteSelected'), count ? text('deleteSelectedN', { count: count }) : text('deleteSelected'), count > 0);
        var all = $('selectAll');
        if (all && count === 0) { all.checked = false; }
        var bar = $('bulkBar');
        if (bar) {
            bar.classList.toggle('visible', count > 0);
            $('bulkCount').textContent = text('selectedN', { count: count });
        }
    }

    /** Replaces the ids[] fields of a form with the given IDs. */
    function setIds(form, ids) {
        Array.prototype.forEach.call(form.querySelectorAll('input[name="ids[]"]'), function (n) { n.remove(); });
        ids.forEach(function (id) {
            var input = document.createElement('input');
            input.type = 'hidden';
            input.name = 'ids[]';
            input.value = id;
            form.appendChild(input);
        });
    }

    document.addEventListener('change', function (event) {
        var box = event.target;
        if (!box.classList || !box.classList.contains('sig-checkbox')) { return; }
        if (box.id === 'selectAll') {
            rowBoxes().forEach(function (cb) { cb.checked = box.checked; });
        }
        updateSelection();
    });

    function runBulk(btn) {
        var ids = selectedIds();
        if (!ids.length) { return; }
        var question = btn.getAttribute('data-confirm');
        if (question && !window.confirm(question + ' (' + ids.length + ')')) { return; }
        var form = $('bulkBar');
        setIds(form, ids);
        $('bulkAction').value = btn.getAttribute('data-bulk');
        var mode = $('bulkMode');
        if (mode) { mode.value = btn.getAttribute('data-mode') || 'add'; }
        $('bulkActive').value = btn.getAttribute('data-active') || '';
        form.submit();
    }

    function deleteSelected() {
        var ids = selectedIds();
        if (!ids.length || !window.confirm(text('deleteN', { count: ids.length }))) { return; }
        var form = $('deleteSelectedForm');
        setIds(form, ids);
        form.submit();
    }

    function deleteAll() {
        if (window.confirm(String(cfg.deleteAll || '') + ' (' + Number(cfg.total || 0) + ')')) {
            $('deleteAllForm').submit();
        }
    }

    // ------------------------------------------------------------------
    // Sending by mail: live progress from a streamed answer, stop at once
    // ------------------------------------------------------------------
    var abortController = null;

    function log(message, kind) {
        var box = $('progressLog');
        var line = document.createElement('div');
        line.textContent = '> ' + message; // server messages may contain user data
        if (kind) { line.className = 'log-' + kind; }
        box.appendChild(line);
        box.scrollTop = box.scrollHeight;
    }

    function setProgress(current, total) {
        var pct = total > 0 ? Math.round((current / total) * 100) : 0;
        $('progressBarFill').style.width = pct + '%';
        $('progressText').textContent = text('progress', { current: current, total: total });
        $('progressPercent').textContent = pct + '%';
    }

    function finishSending() {
        var close = $('btnCloseProgress');
        close.classList.remove('btn-disabled');
        close.textContent = text('doneClose');
        close.setAttribute('data-reload', '1');
        var cancel = $('btnCancelProgress');
        cancel.classList.add('btn-disabled');
        cancel.disabled = true;
        abortController = null;
    }

    function handleEvent(data) {
        if (!data || typeof data !== 'object') { return; }
        if (data.status === 'finished') {
            log(text('done', { summary: data.summary || '' }), 'ok');
            finishSending();
        } else if (data.status === 'fatal_error') {
            log(text('error', { message: data.message || '' }), 'fatal');
            finishSending();
        } else {
            log(String(data.message || ''), data.status === 'error' ? 'error' : '');
            if (data.progress && data.progress.total) {
                setProgress(Number(data.progress.current) || 0, Number(data.progress.total) || 0);
            }
        }
    }

    function sendSelected() {
        var ids = selectedIds();
        if (!ids.length || !window.confirm(text('sendConfirm', { count: ids.length }))) { return; }

        var fill = $('progressBarFill');
        fill.classList.remove('is-aborted');
        setProgress(0, ids.length);
        var box = $('progressLog');
        box.textContent = '';
        log(text('connecting'));

        var close = $('btnCloseProgress');
        close.classList.add('btn-disabled');
        close.removeAttribute('data-reload');
        var cancel = $('btnCancelProgress');
        cancel.disabled = false;
        cancel.classList.remove('btn-disabled');
        cancel.classList.add('btn-panic');
        cancel.querySelector('.btn-label').textContent = text('stopNow');
        openDialog(progressModal);

        var token = document.querySelector('meta[name="csrf-token"]');
        var body = new FormData();
        body.append('csrf_token', token ? token.getAttribute('content') : '');
        ids.forEach(function (id) { body.append('ids[]', id); });

        abortController = new AbortController();
        fetch('send_signature.php', { method: 'POST', body: body, credentials: 'same-origin', signal: abortController.signal })
            .then(function (response) {
                if (!response.ok || !response.body) { throw new Error(text('networkError')); }
                var reader = response.body.getReader();
                var decoder = new TextDecoder('utf-8');
                var buffer = '';
                function pump() {
                    return reader.read().then(function (chunk) {
                        if (chunk.done) { return; }
                        buffer += decoder.decode(chunk.value, { stream: true });
                        var parts = buffer.split('\n\n');
                        buffer = parts.pop(); // keep the incomplete last event
                        parts.forEach(function (part) {
                            if (part.indexOf('data: ') !== 0) { return; }
                            try { handleEvent(JSON.parse(part.slice(6).trim())); } catch (e) { /* skip a broken event */ }
                        });
                        return pump();
                    });
                }
                return pump();
            })
            .catch(function (err) {
                if (err && err.name === 'AbortError') {
                    log('🛑 ' + text('aborted'), 'fatal');
                    fill.classList.add('is-aborted');
                    log(text('closed'));
                } else {
                    log(text('systemError', { message: err && err.message ? err.message : '' }), 'fatal');
                }
                finishSending();
            });
    }

    function stopSending() {
        // No confirmation on purpose: stop at once.
        if (!abortController) { return; }
        abortController.abort();
        var cancel = $('btnCancelProgress');
        cancel.querySelector('.btn-label').textContent = text('stopped');
        cancel.classList.add('btn-disabled');
    }

    // ------------------------------------------------------------------
    // Clicks (delegated, so rows added by the infinite scroll work too)
    // ------------------------------------------------------------------
    document.addEventListener('click', function (event) {
        var el = event.target.closest('[data-edit-id], [data-sync-id], [data-bulk], [data-action], #btnCancelProgress, #btnCloseProgress');
        if (!el) { return; }
        if (el.hasAttribute('data-edit-id')) {
            openEdit(el.getAttribute('data-edit-id'));
        } else if (el.hasAttribute('data-sync-id')) {
            var data = rowData(el.getAttribute('data-sync-id'));
            if (data) { showSyncDetails(data.sync); }
        } else if (el.hasAttribute('data-bulk')) {
            runBulk(el);
        } else if (el.id === 'btnCancelProgress') {
            stopSending();
        } else if (el.id === 'btnCloseProgress') {
            if (el.classList.contains('btn-disabled')) { return; }
            closeDialog(progressModal);
            if (el.getAttribute('data-reload') === '1') { window.location.reload(); }
        } else {
            var action = el.getAttribute('data-action');
            if (el.classList.contains('btn-disabled')) { return; }
            if (action === 'send-selected') { sendSelected(); }
            else if (action === 'delete-selected') { deleteSelected(); }
            else if (action === 'delete-all') { deleteAll(); }
        }
    });

    // ------------------------------------------------------------------
    // Infinite scroll
    // ------------------------------------------------------------------
    function initInfiniteScroll() {
        var list = $('signatureListContainer');
        var sentinel = $('sentinel');
        var loader = $('infiniteLoader');
        if (!list || !sentinel || !('IntersectionObserver' in window)) { return; }
        if (list.querySelector('.empty-state')) { sentinel.hidden = true; return; }

        var page = 1;
        var loading = false;
        var more = true;
        var observer = new IntersectionObserver(function (entries) {
            if (entries[0].isIntersecting) { loadMore(); }
        }, { rootMargin: '100px' });

        function stop() {
            more = false;
            sentinel.hidden = true;
            observer.disconnect();
            $('endOfResults').style.display = 'block';
        }

        function loadMore() {
            if (loading || !more) { return; }
            loading = true;
            loader.style.display = 'block';
            // Relative URL: works with and without the pretty URLs of .htaccess.
            var url = '?ajax=1&page=' + (page + 1) + (cfg.listQuery ? '&' + cfg.listQuery : '');
            fetch(url, { credentials: 'same-origin' })
                .then(function (r) { if (!r.ok) { throw new Error(String(r.status)); } return r.text(); })
                .then(function (html) {
                    loader.style.display = 'none';
                    loading = false;
                    if (html.trim() === '') { stop(); return; }
                    page++;
                    // Rows rendered by the server for this list (escaped there).
                    list.insertAdjacentHTML('beforeend', html);
                    updateSelection();
                })
                .catch(function () { loading = false; loader.style.display = 'none'; });
        }

        observer.observe(sentinel);
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', function () { updateSelection(); initInfiniteScroll(); });
    } else {
        updateSelection();
        initInfiniteScroll();
    }
})();
