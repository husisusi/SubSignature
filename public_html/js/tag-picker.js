/**
 * tag-picker.js - the tag choice of the CSV and LDAP import (includes/tag_picker.php).
 * Shows the fields for a new tag (name, colour) only while "New tag..." is chosen.
 */
(function () {
    'use strict';

    function sync(picker) {
        var select = picker.querySelector('[data-tag-select]');
        var extra = picker.querySelector('[data-tag-new]');
        if (select && extra) {
            extra.hidden = select.value !== '__new__';
        }
    }

    document.addEventListener('change', function (event) {
        if (event.target.matches && event.target.matches('[data-tag-select]')) {
            var picker = event.target.closest('[data-tag-picker]');
            if (picker) { sync(picker); }
        }
    });

    function init() {
        Array.prototype.forEach.call(document.querySelectorAll('[data-tag-picker]'), sync);
    }
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
