/**
 * unsaved.js - warns before unsaved changes are lost.
 *
 * Forms marked with data-unsaved-warning are compared with their state after
 * the page has loaded; pages with their own editors register a check with
 * SubSigUnsaved.add(). When something differs and the user leaves the page
 * (link, menu, reload, closing the tab), the browser asks "Leave page?" with
 * its own Leave / Cancel buttons. Submitting the watched form itself (saving)
 * never asks.
 *
 * Nothing is stored or sent: the comparison happens in memory only.
 */
(function () {
    'use strict';

    var checks = [];      // { form: HTMLFormElement|null, dirty: function }
    var saving = false;   // set while a watched form is being submitted

    function anyDirty() {
        if (saving) { return false; }
        for (var i = 0; i < checks.length; i++) {
            try { if (checks[i].dirty()) { return true; } } catch (e) { /* ignore a broken check */ }
        }
        return false;
    }

    /** Current state of a form's visible fields (hidden fields are set by scripts). */
    function formState(form) {
        var parts = [];
        Array.prototype.forEach.call(form.elements, function (el) {
            if (!el.name || el.disabled) { return; }
            var type = (el.type || '').toLowerCase();
            if (type === 'hidden' || type === 'submit' || type === 'button' || type === 'reset' || type === 'image') { return; }
            if (type === 'checkbox' || type === 'radio') {
                parts.push(el.name + '=' + (el.checked ? '1' : '0'));
            } else if (type === 'file') {
                parts.push(el.name + '=' + (el.files ? el.files.length : 0));
            } else if (el.tagName === 'SELECT' && el.multiple) {
                parts.push(el.name + '=' + Array.prototype.filter.call(el.options, function (o) { return o.selected; })
                    .map(function (o) { return o.value; }).join(','));
            } else {
                parts.push(el.name + '=' + el.value);
            }
        });
        return parts.join('\u0000');
    }

    function watchSubmit(form) {
        if (!form || form.getAttribute('data-unsaved-bound') === '1') { return; }
        form.setAttribute('data-unsaved-bound', '1');
        form.addEventListener('submit', function (event) {
            saving = true;
            // A page script may still cancel the submit (confirm dialog, checks).
            window.setTimeout(function () { if (event.defaultPrevented) { saving = false; } }, 0);
        });
    }

    var api = {
        /** Registers a check; form (optional) is the form that saves the changes. */
        add: function (form, dirtyFn) {
            if (typeof dirtyFn !== 'function') { return; }
            checks.push({ form: form || null, dirty: dirtyFn });
            if (form) { watchSubmit(form); }
        },
        isDirty: anyDirty,
        /** Asks before an action inside the page would throw changes away. */
        confirmDiscard: function (message) {
            return !anyDirty() || window.confirm(message);
        }
    };
    window.SubSigUnsaved = api;

    window.addEventListener('beforeunload', function (event) {
        if (!anyDirty()) { return undefined; }
        event.preventDefault();
        event.returnValue = '';   // the browser shows its own text
        return '';
    });

    // A page restored from the back/forward cache starts clean again.
    window.addEventListener('pageshow', function (event) {
        if (event.persisted) { saving = false; }
    });

    // Plain forms: the baseline is taken once the page and its scripts are ready.
    window.addEventListener('load', function () {
        Array.prototype.forEach.call(document.querySelectorAll('form[data-unsaved-warning]'), function (form) {
            var baseline = formState(form);
            api.add(form, function () { return formState(form) !== baseline; });
        });
    });
})();
