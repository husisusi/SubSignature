"""Security checks in the running application: security headers, CSRF protection,
no requests to other servers, script in user data stays text, rights checked on
the server, include files not callable, sign-out ends the session."""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import *  # noqa: E402,F401,F403
from playwright.sync_api import sync_playwright  # noqa: E402

errors = []
external = []
dialogs = []

PAGES = ['generator.php', 'all_signatures.php', 'csv_import.php', 'admin_ldap.php', 'export_signatures.php',
         'admin_templates.php', 'template_editor.php', 'backup_templates.php', 'admin_images.php',
         'admin_api.php', 'admin_gmail.php', 'admin_users.php', 'register.php?admin=1', 'admin_config.php', 'admin_logs.php',
         'profile.php', 'change_password.php', 'about.php']
XSS = '<img src=x onerror=alert(1)>'
# Ends a <script> data block early if a page embeds user data unescaped.
XSS_SCRIPT = '</script><script>alert(2)</script>'
# Pages rebuilt without any inline script: their CSP forbids 'unsafe-inline' scripts.
STRICT_PAGES = ['generator.php', 'all_signatures.php', 'csv_import.php', 'admin_ldap.php', 'export_signatures.php',
                'admin_templates.php', 'template_editor.php', 'backup_templates.php', 'admin_images.php',
                'admin_api.php', 'admin_gmail.php', 'admin_users.php', 'admin_config.php', 'admin_logs.php', 'register.php',
                'profile.php', 'change_password.php', 'about.php', 'index.php', 'install.php']
INLINE_SCRIPT = re.compile(r'<script(?![^>]*\bsrc=)(?![^>]*type="application/json")[^>]*>', re.I)
INLINE_HANDLER = re.compile(r'<[^>]+\son[a-z]+\s*=', re.I)


def script_src(csp):
    for part in csp.split(';'):
        part = part.strip()
        if part.startswith('script-src'):
            return part
    return ''

with sync_playwright() as p:
    br = launch(p)
    ctx = br.new_context(viewport={'width': 1400, 'height': 900})
    pg = ctx.new_page()
    watch(pg, errors, external)
    pg.on('dialog', lambda d: (dialogs.append(d.message), d.dismiss()))
    install(pg)
    login(pg)

    # --- Security headers on every page
    for u in ['index.php', 'install.php'] + PAGES:
        resp = pg.goto(BASE + '/' + u)
        h = resp.headers
        if u == 'install.php':
            # The locked installer answers 403 on purpose; the browser logs that.
            check('install.php: locked after the installation', resp.status == 403, resp.status)
            errors[:] = [x for x in errors if 'install.php' not in str(x)]
        csp = h.get('content-security-policy', '')
        check(u + ': CSP default-src self', "default-src 'self'" in csp, csp[:120])
        # The bundled code editor (Ace) needs eval - allowed on the template editor only.
        if u != 'template_editor.php':
            check(u + ': CSP no unsafe-eval', 'unsafe-eval' not in csp, csp[:120])
        check(u + ': CSP blocks framing', "frame-ancestors 'none'" in csp or h.get('x-frame-options') == 'DENY', csp[:120])
        check(u + ': nosniff', h.get('x-content-type-options') == 'nosniff')
        check(u + ': no-store', 'no-store' in h.get('cache-control', ''))
        if u.split('?')[0] in STRICT_PAGES:
            check(u + ': CSP allows no inline script', 'unsafe-inline' not in script_src(csp), script_src(csp))
            html = pg.content()
            check(u + ': no inline <script> code', not INLINE_SCRIPT.search(html), (INLINE_SCRIPT.findall(html) or [''])[:1])
            check(u + ': no inline event handlers', not INLINE_HANDLER.search(html), (INLINE_HANDLER.findall(html) or [''])[:1])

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
    # A name that tries to close the page's JSON data blocks stays data, too.
    admin_id = db("SELECT id FROM users WHERE username='admin'")[0][0]
    db("INSERT INTO user_signatures (user_id, name, role, email, phone, template) "
       "VALUES (?, ?, ?, 'xss2@example.com', '+49 30 1', 'signature_default.html')", admin_id, XSS_SCRIPT, XSS_SCRIPT)
    sid2 = db("SELECT id FROM user_signatures WHERE email='xss2@example.com'")[0][0]
    for u in ('generator.php', 'all_signatures.php'):
        pg.goto(BASE + '/' + u)
        pg.wait_for_timeout(400)
        check('XSS: data block holds on ' + u, pg.locator('script:not([src]):not([type="application/json"])').count() == 0)
    pg.goto(BASE + '/all_signatures.php?search=xss2')
    pg.locator('button[data-edit-id="%d"]' % sid2).click()
    check('XSS: edit dialog shows the name as text', pg.input_value('#edit_name') == XSS_SCRIPT, pg.input_value('#edit_name'))
    pg.keyboard.press('Escape')
    pg.goto(BASE + '/generator.php?search=xss2')
    pg.locator('button[data-preview-id="%d"]' % sid2).click()
    pg.wait_for_timeout(400)
    check('XSS: saved preview shows the name as text', XSS_SCRIPT in pg.frame_locator('#modalFrame').locator('body').inner_text())
    pg.keyboard.press('Escape')
    check('XSS: no dialog was opened', not dialogs, dialogs)

    # --- Include files are never served on their own
    for inc in ('includes/sidebar.php', 'includes/navbar.php', 'includes/settings_index.php', 'includes/signature_list.php',
                'includes/csv_import.php', 'includes/tag_picker.php', 'includes/template_admin.php',
                'includes/uploads.php', 'includes/api_tokens.php', 'includes/GmailService.php', 'includes/system_admin.php',
                'includes/account.php'):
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
