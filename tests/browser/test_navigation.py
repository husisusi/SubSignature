"""Navigation (2.0): grouped and foldable menu per role, current page and tabs on
every page at three widths, no horizontal overflow, user menu, narrow sidebar,
settings search, German and Arabic (right to left), phones, hostile values in
localStorage, pages without JavaScript, and admin pages still refused to
technicians and users when opened directly."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import *  # noqa: E402,F401,F403
from playwright.sync_api import sync_playwright  # noqa: E402

errors = []      # console errors and page errors
external = []    # requests that left the test server

ADMIN_PAGES = ['generator.php', 'all_signatures.php', 'csv_import.php', 'admin_ldap.php', 'export_signatures.php',
               'admin_templates.php', 'template_editor.php', 'backup_templates.php', 'admin_images.php',
               'admin_api.php', 'admin_gmail.php', 'admin_users.php', 'register.php', 'admin_config.php',
               'admin_logs.php', 'profile.php', 'change_password.php', 'about.php']
TECH_PAGES = ['generator.php', 'all_signatures.php', 'csv_import.php', 'admin_ldap.php', 'export_signatures.php',
              'admin_templates.php', 'template_editor.php', 'backup_templates.php', 'admin_images.php',
              'admin_api.php', 'profile.php', 'change_password.php', 'about.php']
USER_PAGES = ['generator.php', 'all_signatures.php', 'csv_import.php', 'export_signatures.php',
              'profile.php', 'change_password.php', 'about.php']
ACTIVE = {  # page -> menu link that must be marked as current
    'generator.php': 'generator.php', 'all_signatures.php': 'all_signatures.php',
    'csv_import.php': 'csv_import.php', 'admin_ldap.php': 'csv_import.php', 'export_signatures.php': 'csv_import.php',
    'admin_templates.php': 'admin_templates.php', 'template_editor.php': 'admin_templates.php',
    'backup_templates.php': 'admin_templates.php', 'admin_images.php': 'admin_images.php',
    'admin_api.php': 'admin_api.php', 'admin_gmail.php': 'admin_gmail.php', 'admin_users.php': 'admin_users.php',
    'register.php': 'admin_users.php', 'admin_config.php': 'admin_config.php', 'admin_logs.php': 'admin_logs.php',
}
TABS = {
    'admin_templates.php': ('templates', 'admin_templates.php'), 'template_editor.php': ('templates', 'template_editor.php'),
    'backup_templates.php': ('templates', 'backup_templates.php'), 'csv_import.php': ('transfer', 'csv_import.php'),
    'admin_ldap.php': ('transfer', 'admin_ldap.php'), 'export_signatures.php': ('transfer', 'export_signatures.php'),
}


def menu(pg):
    return pg.evaluate("""() => Array.from(document.querySelectorAll('#appNav .nav-group')).map(g => [
        g.dataset.group, Array.from(g.querySelectorAll('.nav-link')).map(a => a.getAttribute('href'))])""")


def no_overflow(pg):
    return pg.evaluate("() => document.documentElement.scrollWidth <= document.documentElement.clientWidth + 1")


def page_round(pg, pages, role, width):
    for u in pages:
        pg.goto(BASE + '/' + u + ('?admin=1' if u == 'register.php' else ''))
        pg.wait_for_load_state('load')
        here = pg.url.split('/')[-1].split('?')[0].split('#')[0]
        check('%s %dpx %s opens' % (role, width, u), here == u, pg.url)
        check('%s %dpx %s one sidebar' % (role, width, u), pg.locator('aside.sidebar').count() == 1)
        cur = pg.eval_on_selector_all('#appNav [aria-current="page"]', 'els => els.map(e => e.getAttribute("href"))')
        exp = [ACTIVE[u]] if u in ACTIVE else []
        check('%s %dpx %s current link' % (role, width, u), cur == exp, cur)
        if u in ACTIVE:
            grp_open = pg.eval_on_selector('#appNav .nav-link.active', 'a => a.closest(".nav-group").classList.contains("is-open")')
            check('%s %dpx %s active group open' % (role, width, u), grp_open)
        if u in TABS:
            tabs = pg.eval_on_selector_all('.section-tabs .section-tab', 'els => els.map(e => [e.getAttribute("href"), e.getAttribute("aria-current")])')
            act = [h for h, c in tabs if c == 'page']
            check('%s %dpx %s tab active' % (role, width, u), act == [TABS[u][1]], tabs)
            if TABS[u][0] == 'transfer':
                hrefs = [h for h, _ in tabs]
                check('%s %s LDAP tab only for staff' % (role, u), ('admin_ldap.php' in hrefs) == (role != 'user'), hrefs)
        if u in ('profile.php', 'change_password.php', 'about.php'):
            check('%s %s account button marked' % (role, u), pg.locator('.user-menu-toggle.active').count() == 1)
        check('%s %dpx %s no horizontal overflow' % (role, width, u), no_overflow(pg))


with sync_playwright() as p:
    br = launch(p)
    ctx = br.new_context(locale='en-US', viewport={'width': 1400, 'height': 900})
    pg = ctx.new_page()
    dialogs = []
    pg.on('dialog', lambda d: (dialogs.append(d.message), d.dismiss()))
    watch(pg, errors, external)

    install(pg)
    login(pg)
    tech = add_user('techie', 'technician')
    usr = add_user('normal', 'user')

    # ---------------------------------------------------------------- admin
    m = menu(pg)
    check('admin menu groups', [g for g, _ in m] == ['signatures', 'templates', 'distribution', 'system'], m)
    check('admin menu items', sum(len(i) for _, i in m) == 10, m)
    check('admin Gmail in menu', any('admin_gmail.php' in i for _, i in m))
    for w in (1400, 900, 420):
        pg.set_viewport_size({'width': w, 'height': 900})
        page_round(pg, ADMIN_PAGES, 'admin', w)
    pg.set_viewport_size({'width': 1400, 'height': 900})

    # Group open / close is remembered, the active group always opens.
    pg.goto(BASE + '/generator.php')
    pg.click('.nav-group[data-group=system] .nav-group-toggle')
    check('system group closed', pg.get_attribute('.nav-group[data-group=system] .nav-group-toggle', 'aria-expanded') == 'false')
    check('system items hidden', not pg.is_visible('a.nav-link[href="admin_users.php"]'))
    pg.click('.nav-group[data-group=signatures] .nav-group-toggle')
    check('active group can be closed for now', not pg.is_visible('a.nav-link[href="generator.php"]'))
    pg.goto(BASE + '/all_signatures.php')
    check('after reload: system still closed', not pg.is_visible('a.nav-link[href="admin_users.php"]'))
    check('after reload: active group open again', pg.is_visible('a.nav-link[href="all_signatures.php"]'))
    pg.goto(BASE + '/admin_users.php')
    check('closed group opens when it holds the current page', pg.is_visible('a.nav-link[href="admin_users.php"]'))
    check('aria-expanded follows', pg.get_attribute('.nav-group[data-group=system] .nav-group-toggle', 'aria-expanded') == 'true')
    pg.click('.nav-group[data-group=system] .nav-group-toggle')  # close it again
    pg.click('.nav-group[data-group=system] .nav-group-toggle')  # and open: removed from storage
    pg.click('.nav-group[data-group=signatures] .nav-group-toggle')  # was closed above -> open
    stored = pg.evaluate("() => localStorage.getItem('subsig-nav-closed')")
    check('storage empty when all open', stored == '', stored)
    shot(pg, 'admin_wide')

    # User menu
    pg.goto(BASE + '/admin_templates.php')
    check('user menu hidden at first', not pg.is_visible('#userMenuPanel'))
    pg.click('.user-menu-toggle')
    check('user menu opens', pg.is_visible('#userMenuPanel'))
    check('aria-expanded true', pg.get_attribute('.user-menu-toggle', 'aria-expanded') == 'true')
    for sel in ('a[href="profile.php"]', 'a[href="change_password.php"]', 'a[href="about.php"]', '.lang-switch select',
                '.theme-switch button[data-mode=dark]', 'a.btn-logout[href="logout.php"]'):
        check('user menu has ' + sel, pg.is_visible('#userMenuPanel ' + sel))
    check('focus moved into menu', pg.evaluate("() => document.getElementById('userMenuPanel').contains(document.activeElement)"))
    shot(pg, 'admin_usermenu')
    pg.keyboard.press('Escape')
    check('Escape closes user menu', not pg.is_visible('#userMenuPanel'))
    check('focus back on button', pg.evaluate("() => document.activeElement.classList.contains('user-menu-toggle')"))
    pg.click('.user-menu-toggle')
    pg.click('main h2')
    check('click outside closes', not pg.is_visible('#userMenuPanel'))
    pg.click('.user-menu-toggle')
    pg.click('#userMenuPanel .theme-switch button[data-mode=dark]')
    check('theme switch in user menu works', pg.get_attribute('html', 'data-theme') == 'dark')
    pg.goto(BASE + '/admin_templates.php')
    shot(pg, 'admin_dark')
    pg.click('.user-menu-toggle')
    pg.click('#userMenuPanel .theme-switch button[data-mode=light]')

    # Narrow sidebar
    pg.click('.sidebar-collapse-toggle')
    check('collapsed attribute', pg.get_attribute('html', 'data-sidebar') == 'collapsed')
    pg.wait_for_timeout(400)
    w = pg.evaluate("() => document.querySelector('.sidebar').getBoundingClientRect().width")
    check('sidebar 72px', abs(w - 72) < 1, w)
    pg.wait_for_timeout(300)
    ml = pg.evaluate("() => parseFloat(getComputedStyle(document.querySelector('.main-content')).marginLeft)")
    check('content follows', abs(ml - 72) < 1, ml)
    check('tooltips on icons', pg.get_attribute('a.nav-link[href="admin_api.php"]', 'title') == 'API Tokens')
    check('label still readable for screen readers', pg.inner_text('a.nav-link[href="admin_api.php"] .nav-text') == 'API Tokens'
          or pg.evaluate("() => document.querySelector('a.nav-link[href=\"admin_api.php\"]').textContent.trim()") == 'API Tokens')
    check('collapse button label', pg.get_attribute('.sidebar-collapse-toggle', 'aria-label') == 'Expand menu')
    pg.goto(BASE + '/admin_config.php')
    check('collapsed remembered', pg.get_attribute('html', 'data-sidebar') == 'collapsed')
    check('closed groups ignored in narrow mode', pg.is_visible('a.nav-link[href="admin_users.php"]'))
    pg.click('.user-menu-toggle')
    box = pg.evaluate("() => { const b = document.getElementById('userMenuPanel').getBoundingClientRect(); return [b.left, b.right, b.top, b.bottom]; }")
    check('narrow: user menu fully visible', box[0] >= 72 and box[1] <= 1400 and box[2] >= 0 and box[3] <= 900, box)
    check('narrow: name shown in menu', pg.is_visible('#userMenuPanel .user-menu-head'))
    shot(pg, 'admin_narrow_menu')
    pg.keyboard.press('Escape')
    pg.click('.sidebar-collapse-toggle')
    check('expanded again', pg.get_attribute('html', 'data-sidebar') is None)
    check('no tooltips when wide', pg.get_attribute('a.nav-link[href="admin_api.php"]', 'title') is None)

    # Settings finder
    pg.goto(BASE + '/admin_config.php')
    check('finder: results hidden while empty', not pg.is_visible('#settingsResults'))
    pg.fill('#settingsSearch', 'ldap')
    hits = pg.eval_on_selector_all('#settingsResults li:not([hidden]) a', 'els => els.map(e => e.getAttribute("href"))')
    check('finder: ldap hits', hits == ['#cfg-ldap-schedule', 'admin_ldap.php#ldap-connection', 'admin_ldap.php#ldap-mapping', 'admin_ldap.php#ldap-options'], hits)
    pg.fill('#settingsSearch', 'required')
    hits = pg.eval_on_selector_all('#settingsResults li:not([hidden]) a', 'els => els.map(e => e.getAttribute("href"))')
    check('finder: required fields', hits == ['#cfg-company'], hits)
    pg.fill('#settingsSearch', 'smtp test')
    pg.keyboard.press('Enter')
    pg.wait_for_timeout(300)
    check('finder: Enter opens first hit', pg.url.endswith('#cfg-smtp'), pg.url)
    pg.fill('#settingsSearch', 'qqqxx')
    check('finder: no hit message', pg.inner_text('#settingsCount') == 'No matching setting found.')
    pg.fill('#settingsSearch', '<img src=x onerror=alert(1)>')
    pg.wait_for_timeout(200)
    check('finder: input never rendered as HTML', pg.locator('img[src=x]').count() == 0 and not dialogs)
    pg.goto(BASE + '/admin_config.php')
    pg.click('.settings-chip[href="admin_ldap.php#ldap-connection"]')
    pg.wait_for_load_state()
    check('finder: chip opens LDAP connection', pg.url.endswith('admin_ldap.php#ldap-connection'))

    # Language switch in the user menu, German texts
    pg.goto(BASE + '/generator.php')
    pg.click('.user-menu-toggle')
    with pg.expect_navigation():
        pg.select_option('#userMenuPanel .lang-switch select', 'de')
    labels = pg.eval_on_selector_all('#appNav .nav-group-title', 'els => els.map(e => e.textContent.trim())')
    check('German group names', labels == ['Signaturen', 'Design', 'Verteilung', 'System'], labels)
    check('German item', pg.inner_text('a.nav-link[href="admin_users.php"]').strip() == 'Benutzer')
    pg.goto(BASE + '/admin_config.php')
    pg.fill('#settingsSearch', 'pflicht')
    hits = pg.eval_on_selector_all('#settingsResults li:not([hidden]) a', 'els => els.map(e => e.getAttribute("href"))')
    check('German finder: Pflichtfelder', hits == ['#cfg-company'], hits)
    shot(pg, 'de_settings')

    # Arabic (right to left)
    pg.click('.user-menu-toggle')
    with pg.expect_navigation():
        pg.select_option('#userMenuPanel .lang-switch select', 'ar')
    pg.goto(BASE + '/admin_templates.php')
    sb = pg.evaluate("() => document.querySelector('.sidebar').getBoundingClientRect().right")
    check('RTL: sidebar on the right', abs(sb - 1400) < 2, sb)
    pg.click('.sidebar-collapse-toggle')
    pg.wait_for_timeout(300)
    pg.click('.user-menu-toggle')
    box = pg.evaluate("() => { const b = document.getElementById('userMenuPanel').getBoundingClientRect(); return [b.left, b.right]; }")
    check('RTL narrow: menu left of the sidebar', box[1] <= 1400 - 72 and box[0] >= 0, box)
    shot(pg, 'ar_narrow')
    pg.keyboard.press('Escape')
    pg.click('.sidebar-collapse-toggle')
    shot(pg, 'ar_wide')
    pg.click('.user-menu-toggle')
    with pg.expect_navigation():
        pg.select_option('#userMenuPanel .lang-switch select', 'en')

    # Mobile
    pg.set_viewport_size({'width': 400, 'height': 800})
    pg.goto(BASE + '/all_signatures.php')
    check('mobile: menu hidden', not pg.is_visible('#appNav'))
    pg.click('.nav-mobile-toggle')
    check('mobile: menu opens', pg.is_visible('#appNav') and pg.get_attribute('.nav-mobile-toggle', 'aria-expanded') == 'true')
    shot(pg, 'mobile_nav')
    pg.keyboard.press('Escape')
    check('mobile: Escape closes', not pg.is_visible('#appNav'))
    pg.click('.nav-mobile-toggle')
    pg.click('a.nav-link[href="admin_api.php"]')
    pg.wait_for_load_state()
    check('mobile: link works', pg.url.endswith('admin_api.php'))
    pg.click('.user-menu-toggle')
    box = pg.evaluate("() => { const b = document.getElementById('userMenuPanel').getBoundingClientRect(); return [b.left, b.right, b.top]; }")
    check('mobile: user menu on screen', box[0] >= 0 and box[1] <= 400, box)
    shot(pg, 'mobile_user')
    pg.keyboard.press('Escape')
    pg.set_viewport_size({'width': 1400, 'height': 900})

    # Stored values are only layout switches: hostile values are ignored.
    pg.goto(BASE + '/generator.php')
    pg.evaluate("""() => { localStorage.setItem('subsig-nav-closed', '"><img src=x onerror=alert(1)> system');
                          localStorage.setItem('subsig-sidebar', '"><svg onload=alert(2)>'); }""")
    pg.goto(BASE + '/generator.php')
    check('storage: hostile parts dropped', pg.get_attribute('html', 'data-nav-closed') == 'system', pg.get_attribute('html', 'data-nav-closed'))
    check('storage: sidebar value ignored', pg.get_attribute('html', 'data-sidebar') is None)
    check('storage: nothing executed', not dialogs and pg.locator('img[src=x]').count() == 0)
    pg.evaluate("() => { localStorage.clear(); }")

    # Without JavaScript everything stays reachable.
    nojs = br.new_context(java_script_enabled=False, viewport={'width': 1400, 'height': 900}, storage_state=ctx.storage_state())
    pn = nojs.new_page()
    pn.goto(BASE + '/admin_config.php')
    check('no JS: all groups visible', pn.is_visible('a.nav-link[href="admin_logs.php"]') and pn.is_visible('a.nav-link[href="generator.php"]'))
    check('no JS: sign out visible', pn.is_visible('a.btn-logout'))
    check('no JS: profile link visible', pn.is_visible('#userMenuPanel a[href="profile.php"]'))
    shot(pn, 'nojs')
    pn.set_viewport_size({'width': 400, 'height': 800})
    pn.goto(BASE + '/generator.php')
    check('no JS mobile: menu visible', pn.is_visible('a.nav-link[href="all_signatures.php"]'))
    nojs.close()

    # ----------------------------------------------------------- technician
    login(pg, 'techie', USER_PW)
    m = menu(pg)
    check('technician groups', [g for g, _ in m] == ['signatures', 'templates', 'distribution'], m)
    check('technician: no Gmail', not any('admin_gmail.php' in i for _, i in m))
    page_round(pg, TECH_PAGES, 'tech', 1400)
    for u in ('admin_config.php', 'admin_users.php', 'admin_gmail.php', 'admin_logs.php'):
        resp = pg.goto(BASE + '/' + u)
        here = pg.url.split('/')[-1].split('?')[0]
        check('technician still blocked from ' + u, here != u or resp.status in (302, 403), (pg.url, resp.status))

    # ----------------------------------------------------------------- user
    login(pg, 'normal', USER_PW)
    m = menu(pg)
    check('user groups', m == [['signatures', ['generator.php', 'all_signatures.php', 'csv_import.php']]], m)
    page_round(pg, USER_PAGES, 'user', 1400)
    pg.set_viewport_size({'width': 400, 'height': 800})
    page_round(pg, USER_PAGES, 'user', 400)
    pg.set_viewport_size({'width': 1400, 'height': 900})
    for u in ('admin_templates.php', 'admin_ldap.php', 'admin_api.php', 'admin_config.php', 'admin_images.php'):
        resp = pg.goto(BASE + '/' + u)
        here = pg.url.split('/')[-1].split('?')[0]
        check('user still blocked from ' + u, here != u or resp.status in (302, 403), (pg.url, resp.status))
    pg.goto(BASE + '/csv_import.php')
    shot(pg, 'user_import')

    # Sign out from the user menu
    pg.goto(BASE + '/generator.php')
    pg.click('.user-menu-toggle')
    pg.click('#userMenuPanel a.btn-logout')
    pg.wait_for_load_state()
    pg.goto(BASE + '/generator.php')
    check('signed out', 'generator.php' not in pg.url, pg.url)

    check('no console errors', not errors, errors[:5])
    check('no requests to other servers', not external, sorted(set(external))[:5])
    check('no dialogs', not dialogs, dialogs)
    br.close()

finish()
