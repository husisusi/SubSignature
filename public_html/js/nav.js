/**
 * nav.js - behaviour of the sidebar (includes/sidebar.php).
 *
 *  - menu groups open / close (state per browser, the group of the current
 *    page is always open when a page loads)
 *  - narrow icon-only sidebar (state per browser)
 *  - user menu (profile, language, theme, sign out)
 *  - menu button on small screens
 *
 * Only layout choices are stored (localStorage, keys "subsig-nav-closed" and
 * "subsig-sidebar"); nothing about the user or the data. The first paint uses
 * the same values: js/theme.js applies them to <html> before the page is drawn.
 * Built with DOM methods only, no HTML strings, no inline handlers.
 */
(function () {
    'use strict';

    var KEY_CLOSED = 'subsig-nav-closed';
    var KEY_SIDEBAR = 'subsig-sidebar';
    var GROUP_ID = /^[a-z]{1,20}$/;
    var root = document.documentElement;

    function readClosed() {
        var list = [];
        try {
            var raw = window.localStorage.getItem(KEY_CLOSED) || '';
            raw.split(' ').forEach(function (id) {
                if (GROUP_ID.test(id) && list.indexOf(id) === -1) { list.push(id); }
            });
        } catch (e) { /* storage blocked: everything open */ }
        return list;
    }

    function writeClosed(list) {
        try { window.localStorage.setItem(KEY_CLOSED, list.join(' ')); } catch (e) { /* ignore */ }
        if (list.length) { root.setAttribute('data-nav-closed', list.join(' ')); }
        else { root.removeAttribute('data-nav-closed'); }
    }

    function init() {
        var sidebar = document.getElementById('appSidebar');
        if (!sidebar) { return; }
        root.setAttribute('data-js', '1');

        // ------------------------------------------------------------------
        // Menu groups
        // ------------------------------------------------------------------
        var closed = readClosed();
        var groups = sidebar.querySelectorAll('.nav-group');

        function setGroup(group, open) {
            group.classList.toggle('is-open', open);
            group.classList.toggle('is-closed', !open);
            var btn = group.querySelector('.nav-group-toggle');
            if (btn) { btn.setAttribute('aria-expanded', open ? 'true' : 'false'); }
        }

        Array.prototype.forEach.call(groups, function (group) {
            var id = group.getAttribute('data-group') || '';
            var open = group.classList.contains('has-active') || closed.indexOf(id) === -1;
            setGroup(group, open);
            var btn = group.querySelector('.nav-group-toggle');
            if (!btn) { return; }
            btn.addEventListener('click', function () {
                var nowOpen = !group.classList.contains('is-open');
                setGroup(group, nowOpen);
                if (!GROUP_ID.test(id)) { return; }
                var list = readClosed().filter(function (x) { return x !== id; });
                if (!nowOpen) { list.push(id); }
                writeClosed(list);
            });
        });

        // ------------------------------------------------------------------
        // Narrow sidebar (icons only)
        // ------------------------------------------------------------------
        var collapseBtn = sidebar.querySelector('.sidebar-collapse-toggle');
        var mqCompact = window.matchMedia ? window.matchMedia('(max-width: 1024px) and (min-width: 769px)') : null;
        var mqMobile = window.matchMedia ? window.matchMedia('(max-width: 768px)') : null;

        function isCollapsedPref() { return root.getAttribute('data-sidebar') === 'collapsed'; }
        function isCompact() {
            if (mqMobile && mqMobile.matches) { return false; }
            return isCollapsedPref() || !!(mqCompact && mqCompact.matches);
        }

        // Icon-only links get their name as tooltip; the text itself stays
        // readable for screen readers (visually hidden, not removed).
        function updateTooltips() {
            var compact = isCompact();
            Array.prototype.forEach.call(sidebar.querySelectorAll('.nav-link'), function (link) {
                var label = link.getAttribute('data-label') || '';
                if (compact && label) { link.setAttribute('title', label); }
                else { link.removeAttribute('title'); }
            });
        }

        function updateCollapseButton() {
            if (!collapseBtn) { return; }
            var collapsed = isCollapsedPref();
            var label = collapsed ? sidebar.getAttribute('data-label-expand') : sidebar.getAttribute('data-label-collapse');
            collapseBtn.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
            if (label) {
                collapseBtn.setAttribute('aria-label', label);
                collapseBtn.setAttribute('title', label);
            }
            var icon = collapseBtn.querySelector('i');
            if (icon) { icon.className = 'fas ' + (collapsed ? 'fa-angles-right' : 'fa-angles-left'); }
        }

        if (collapseBtn) {
            collapseBtn.addEventListener('click', function () {
                var collapsed = !isCollapsedPref();
                if (collapsed) { root.setAttribute('data-sidebar', 'collapsed'); }
                else { root.removeAttribute('data-sidebar'); }
                try { window.localStorage.setItem(KEY_SIDEBAR, collapsed ? 'collapsed' : 'expanded'); } catch (e) { /* ignore */ }
                closeUserMenu(false);
                updateCollapseButton();
                updateTooltips();
            });
        }
        function onMediaChange() { closeUserMenu(false); closeMobileNav(false); updateTooltips(); }
        [mqCompact, mqMobile].forEach(function (mq) {
            if (!mq) { return; }
            if (mq.addEventListener) { mq.addEventListener('change', onMediaChange); }
            else if (mq.addListener) { mq.addListener(onMediaChange); }
        });

        // Keep several open tabs in sync.
        window.addEventListener('storage', function (event) {
            if (event.key === KEY_SIDEBAR) {
                var value = '';
                try { value = window.localStorage.getItem(KEY_SIDEBAR) || ''; } catch (e) { value = ''; }
                if (value === 'collapsed') { root.setAttribute('data-sidebar', 'collapsed'); }
                else { root.removeAttribute('data-sidebar'); }
                updateCollapseButton();
                updateTooltips();
            }
        });

        // ------------------------------------------------------------------
        // User menu
        // ------------------------------------------------------------------
        var userBtn = sidebar.querySelector('.user-menu-toggle');
        var userPanel = document.getElementById('userMenuPanel');

        function userMenuOpen() { return !!userPanel && userPanel.classList.contains('is-open'); }

        function openUserMenu() {
            if (!userPanel || !userBtn) { return; }
            closeMobileNav(false);
            userPanel.classList.add('is-open');
            userBtn.setAttribute('aria-expanded', 'true');
            var first = userPanel.querySelector('a, button, select');
            if (first) { first.focus(); }
        }

        function closeUserMenu(returnFocus) {
            if (!userPanel || !userBtn || !userMenuOpen()) { return; }
            userPanel.classList.remove('is-open');
            userBtn.setAttribute('aria-expanded', 'false');
            if (returnFocus) { userBtn.focus(); }
        }

        if (userBtn && userPanel) {
            userBtn.addEventListener('click', function () {
                if (userMenuOpen()) { closeUserMenu(false); } else { openUserMenu(); }
            });
            // Leaving the menu with Tab closes it.
            userPanel.addEventListener('focusout', function (event) {
                var next = event.relatedTarget;
                if (next && !userPanel.contains(next) && next !== userBtn) { closeUserMenu(false); }
            });
        }

        // ------------------------------------------------------------------
        // Menu button on small screens
        // ------------------------------------------------------------------
        var mobileBtn = sidebar.querySelector('.nav-mobile-toggle');

        function mobileNavOpen() { return sidebar.classList.contains('nav-open'); }

        function closeMobileNav(returnFocus) {
            if (!mobileNavOpen()) { return; }
            sidebar.classList.remove('nav-open');
            if (mobileBtn) {
                mobileBtn.setAttribute('aria-expanded', 'false');
                if (returnFocus) { mobileBtn.focus(); }
            }
        }

        if (mobileBtn) {
            mobileBtn.addEventListener('click', function () {
                if (mobileNavOpen()) { closeMobileNav(false); return; }
                closeUserMenu(false);
                sidebar.classList.add('nav-open');
                mobileBtn.setAttribute('aria-expanded', 'true');
            });
        }

        // Signing out: forget form drafts this tab kept (sessionStorage keys
        // "subsig-form:..." and the key of older versions), so the next person
        // who signs in in this tab never sees them.
        Array.prototype.forEach.call(sidebar.querySelectorAll('a.btn-logout'), function (link) {
            link.addEventListener('click', function () {
                try {
                    for (var i = window.sessionStorage.length - 1; i >= 0; i--) {
                        var key = window.sessionStorage.key(i) || '';
                        if (key.indexOf('subsig-form:') === 0 || key === 'sig_form_data') { window.sessionStorage.removeItem(key); }
                    }
                } catch (e) { /* storage blocked: nothing kept */ }
            });
        });

        // Click outside / Escape closes the open menu.
        document.addEventListener('click', function (event) {
            var target = event.target;
            if (userMenuOpen() && !userPanel.contains(target) && !userBtn.contains(target)) { closeUserMenu(false); }
            if (mobileNavOpen() && !sidebar.contains(target)) { closeMobileNav(false); }
        });
        document.addEventListener('keydown', function (event) {
            if (event.key !== 'Escape') { return; }
            if (userMenuOpen()) { closeUserMenu(true); return; }
            if (mobileNavOpen()) { closeMobileNav(true); }
        });

        updateCollapseButton();
        updateTooltips();

        // The current page stays visible in a long menu.
        var active = sidebar.querySelector('.nav-link.active');
        var menu = document.getElementById('appNav');
        if (active && menu && menu.scrollHeight > menu.clientHeight) {
            var top = active.offsetTop - menu.offsetTop;
            if (top + active.offsetHeight > menu.scrollTop + menu.clientHeight) {
                menu.scrollTop = top - menu.clientHeight / 2;
            }
        }
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
