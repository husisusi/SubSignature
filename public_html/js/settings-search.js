/**
 * settings-search.js - filters the settings finder on the Settings page
 * (includes/settings_index.php). Works only on the texts already on the page:
 * nothing is sent anywhere, nothing is stored.
 */
(function () {
    'use strict';

    function normalize(text) {
        var s = String(text || '').toLowerCase();
        if (s.normalize) { s = s.normalize('NFD').replace(/[̀-ͯ]/g, ''); }
        return s;
    }

    function init() {
        var input = document.getElementById('settingsSearch');
        var list = document.getElementById('settingsResults');
        var status = document.getElementById('settingsCount');
        if (!input || !list) { return; }
        var items = Array.prototype.slice.call(list.querySelectorAll('li[data-search]'));
        items.forEach(function (li) { li.setAttribute('data-norm', normalize(li.getAttribute('data-search'))); });

        function filter() {
            var words = normalize(input.value).split(/\s+/).filter(function (w) { return w !== ''; });
            var shown = 0;
            items.forEach(function (li) {
                var hay = li.getAttribute('data-norm') || '';
                var match = words.length > 0 && words.every(function (w) { return hay.indexOf(w) !== -1; });
                li.hidden = !match;
                if (match) { shown++; }
            });
            list.hidden = shown === 0;
            if (status) { status.textContent = (words.length > 0 && shown === 0) ? (status.getAttribute('data-none') || '') : ''; }
        }

        input.addEventListener('input', filter);
        input.addEventListener('keydown', function (event) {
            if (event.key === 'Enter') {
                // Enter opens the first hit (the search box is not in a form).
                var first = list.querySelector('li:not([hidden]) a');
                if (first) { event.preventDefault(); first.click(); }
            } else if (event.key === 'ArrowDown') {
                var firstLink = list.querySelector('li:not([hidden]) a');
                if (firstLink) { event.preventDefault(); firstLink.focus(); }
            } else if (event.key === 'Escape' && input.value !== '') {
                input.value = '';
                filter();
            }
        });
        list.addEventListener('keydown', function (event) {
            if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') { return; }
            var links = Array.prototype.slice.call(list.querySelectorAll('li:not([hidden]) a'));
            var i = links.indexOf(document.activeElement);
            if (i === -1) { return; }
            event.preventDefault();
            if (event.key === 'ArrowDown' && i < links.length - 1) { links[i + 1].focus(); }
            else if (event.key === 'ArrowUp') { if (i > 0) { links[i - 1].focus(); } else { input.focus(); } }
        });
        filter();
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
