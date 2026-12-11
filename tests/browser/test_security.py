"""Security checks in the running application: security headers, CSRF protection,
no requests to other servers, script in user data stays text, rights checked on
the server, include files not callable, sign-out ends the session."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import *  # noqa: E402,F401,F403
from playwright.sync_api import sync_playwright  # noqa: E402

errors = []
external = []
dialogs = []

PAGES = ['generator.php', 'all_signatures.php', 'csv_import.php', 'admin_ldap.php', 'export_signatures.php',
         'admin_templates.php', 'template_editor.php', 'backup_templates.php', 'admin_images.php',
         'admin_api.php', 'admin_gmail.php', 'admin_users.php', 'admin_config.php', 'admin_logs.php',
         'profile.php', 'change_password.php', 'about.php']
XSS = '<img src=x onerror=alert(1)>'

with sync_playwright() as p:
    br = launch(p)
    ctx = br.new_context(viewport={'width': 1400, 'height': 900})
    pg = ctx.new_page()
    watch(pg, errors, external)
    pg.on('dialog', lambda d: (dialogs.append(d.message), d.dismiss()))
    install(pg)
    login(pg)

    # --- Security headers on every page
    for u in ['index.php'] + PAGES:
        resp = pg.goto(BASE + '/' + u)
        h = resp.headers
        csp = h.get('content-security-policy', '')
        check(u + ': CSP default-src self', "default-src 'self'" in csp, csp[:120])
        # The bundled code editor (Ace) needs eval - allowed on the template editor only.
        if u != 'template_editor.php':
            check(u + ': CSP no unsafe-eval', 'unsafe-eval' not in csp, csp[:120])
        check(u + ': CSP blocks framing', "frame-ancestors 'none'" in csp or h.get('x-frame-options') == 'DENY', csp[:120])
        check(u + ': nosniff', h.get('x-content-type-options') == 'nosniff')
        check(u + ': no-store', 'no-store' in h.get('cache-control', ''))

    # --- CSRF: a POST without the token changes nothing
    before = db("SELECT setting_value FROM system_settings WHERE setting_key='allow_registration'")
    resp = pg.request.post(BASE + '/admin_config.php', form={'save_config': '1', 'allow_registration': '1'})
    after = db("SELECT setting_value FROM system_settings WHERE setting_key='allow_registration'")
    check('CSRF: settings POST without token refused', resp.status == 403, resp.status)
    check('CSRF: settings unchanged', before == after, (before, after))
    resp = pg.request.post(BASE + '/admin_users.php', form={'action': 'delete', 'user_id': '1'})
    check('CSRF: user delete without token refused', resp.status == 403, resp.status)
    check('CSRF: admin still there', db("SELECT COUNT(*) FROM users WHERE username='admin'")[0][0] == 1)
    resp = pg.request.post(BASE + '/admin_config.php', form={'csrf_token': 'wrong', 'save_config': '1', 'allow_registration': '1'})
    check('CSRF: wrong token refused', resp.status == 403, resp.status)

    # --- Script in user data stays text everywhere
    pg.goto(BASE + '/generator.php')
    pg.fill('#inp_name', XSS)
    pg.fill('#inp_role', XSS)
    pg.fill('#inp_email', 'xss@example.com')
    pg.fill('#inp_phone', '+49 30 1234567')
    pg.wait_for_timeout(300)
    pg.click('button[name=action][value=save]')
    pg.wait_for_load_state()
    check('XSS: signature saved', db("SELECT COUNT(*) FROM user_signatures WHERE email='xss@example.com'")[0][0] == 1)
    for u in ('generator.php', 'all_signatures.php', 'export_signatures.php'):
        pg.goto(BASE + '/' + u)
        pg.wait_for_timeout(400)
        check('XSS: no injected element on ' + u, pg.locator('img[src=x]').count() == 0)
    pg.goto(BASE + '/all_signatures.php')
    opener = pg.locator('button[data-sv-open]')
    check('XSS: preview button found', opener.count() >= 1)
    if opener.count():
        opener.first.click()
        pg.wait_for_timeout(800)
        frames_ok = all(f.locator('img[src=x]').count() == 0 for f in pg.frames)
        check('XSS: preview shows no injected element', pg.locator('img[src=x]').count() == 0 and frames_ok)
    check('XSS: no dialog was opened', not dialogs, dialogs)

    # --- Include files are never served on their own
    for inc in ('includes/sidebar.php', 'includes/navbar.php', 'includes/settings_index.php'):
        resp = pg.request.get(BASE + '/' + inc)
        check(inc + ' not callable', resp.status == 404, resp.status)

    # --- Rights are checked on the server, not only by hiding menu entries
    add_user('techie', 'technician')
    add_user('normal', 'user')
    for user, blocked in (('techie', ['admin_config.php', 'admin_users.php', 'admin_gmail.php', 'admin_logs.php']),
                          ('normal', ['admin_templates.php', 'template_editor.php', 'admin_ldap.php', 'admin_api.php',
                                      'admin_images.php', 'backup_templates.php', 'admin_config.php', 'admin_users.php'])):
        login(pg, user, USER_PW)
        for u in blocked:
            resp = pg.goto(BASE + '/' + u)
            here = pg.url.split('/')[-1].split('?')[0]
            check('%s blocked from %s' % (user, u), here != u or resp.status in (302, 403), (pg.url, resp.status))
        resp = pg.request.post(BASE + '/admin_config.php', form={'save_config': '1', 'allow_registration': '1'})
        check('%s cannot post settings' % user, resp.status in (302, 403) or 'admin_config.php' not in resp.url, resp.status)
        reg = db("SELECT setting_value FROM system_settings WHERE setting_key='allow_registration'")
        check('%s: settings unchanged' % user, reg in ([], [('0',)]), reg)

    # --- Sign out ends the session
    login(pg)
    pg.goto(BASE + '/generator.php')
    pg.click('.user-menu-toggle')
    pg.click('#userMenuPanel a.btn-logout')
    pg.wait_for_load_state()
    pg.goto(BASE + '/admin_config.php')
    check('signed out: admin page not reachable', 'admin_config.php' not in pg.url, pg.url)

    check('no console errors', not errors, errors[:5])
    check('no requests to other servers', not external, sorted(set(external))[:5])
    br.close()

finish()
