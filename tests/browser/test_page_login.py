"""Installation, login and logout: the installer (system check, its checks,
the first administrator, then locked for good), the login page (wrong and
unknown names answer the same, deactivated accounts, CSRF, attempt limits per
address and per account, a new session id after signing in, the password
button, answered with a redirect) and logging out."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import *  # noqa: E402,F401,F403
from playwright.sync_api import sync_playwright  # noqa: E402

errors = []
external = []
PW = 'Install-Passw0rd-1'


def sid(ctx):
    for c in ctx.cookies():
        if c['name'].lower().startswith(('phpsessid', 'subsig')) and 'lang' not in c['name']:
            return c['value']
    return ''


def try_login(pg, user, password):
    pg.goto(BASE + '/index.php')
    pg.fill('input[name=username]', user)
    pg.fill('input[name=password]', password)
    with pg.expect_navigation() as nav:
        pg.locator('#loginForm button[type=submit]').click()
    pg.wait_for_load_state()
    return nav.value


def fill_install(pg, user='admin', email='admin@example.com', pw=PW, confirm=None):
    pg.goto(BASE + '/install.php')
    pg.fill('input[name=username]', user)
    pg.fill('input[name=email]', email)
    pg.fill('input[name=password]', pw)
    pg.fill('input[name=confirm_password]', pw if confirm is None else confirm)
    with pg.expect_navigation():
        pg.locator('form button[type=submit]').click()
    pg.wait_for_load_state()
    return pg.inner_text('body')


with sync_playwright() as p:
    br = launch(p)
    ctx = br.new_context(viewport={'width': 1400, 'height': 900}, locale='en-US')
    pg = ctx.new_page()
    watch(pg, errors, external)

    # ------------------------------------------------------------- installer
    pg.goto(BASE + '/install.php')
    body = pg.inner_text('body')
    check('system check shown', 'SQLite3 Extension' in body and 'OK' in body)
    check('install form', pg.locator('input[name=confirm_password]').count() == 1)
    check('install: fields have labels', pg.evaluate("""() => ['username', 'email', 'password', 'confirm_password'].every(n => {
        const i = document.querySelector('input[name=' + n + ']'); return i && i.labels && i.labels.length > 0; })"""))
    check('mismatch refused', 'Passwords do not match.' in fill_install(pg, confirm='Other-Passw0rd-1'))
    check('weak password refused', 'uppercase' in fill_install(pg, pw='weakpassword').lower())
    check('bad user name refused', 'Username must be 3-64 characters' in fill_install(pg, user='a b'))
    token_less = pg.request.post(BASE + '/install.php', form={'username': 'evil', 'password': PW, 'confirm_password': PW})
    check('install: CSRF refused', 'invalid CSRF token' in token_less.text() and db("SELECT COUNT(*) FROM users")[0][0] == 0)
    body = fill_install(pg)
    check('installed', 'System installed successfully.' in body and db("SELECT role, is_active FROM users WHERE username='admin'")[0] == ('admin', 1))
    check('install: continue link', pg.locator('a[href="generator.php"]').count() == 1)
    pg.goto(BASE + '/generator.php')
    check('install: signed in', 'generator.php' in pg.url)
    resp = pg.request.get(BASE + '/install.php')
    check('installer locked', resp.status == 403 and 'System already installed' in resp.text())
    check('locked page is a normal page', '<html' in resp.text().lower() and 'lang=' in resp.text())
    resp = pg.request.post(BASE + '/install.php', form={'username': 'second', 'password': PW, 'confirm_password': PW})
    check('no second administrator', resp.status == 403 and db("SELECT COUNT(*) FROM users")[0][0] == 1)

    # ---------------------------------------------------------------- logout
    pg.goto(BASE + '/logout.php')
    check('logged out', 'index.php' in pg.url and 'Logged Out' in pg.inner_text('body'))
    pg.goto(BASE + '/generator.php')
    check('logged out: pages closed', 'generator.php' not in pg.url)

    # ------------------------------------------------------------------ login
    add_user('una.user', 'user')
    add_user('dora.off', 'user')
    db("UPDATE users SET is_active=0 WHERE username='dora.off'")
    check('password button is a button', pg.locator('.toggle-password').evaluate('el => el.tagName') == 'BUTTON'
          and (pg.get_attribute('.toggle-password', 'aria-label') or '') != '')
    check('login: fields have labels', pg.evaluate("""() => ['username', 'password'].every(n => {
        const i = document.querySelector('#loginForm input[name=' + n + ']'); return i && i.labels && i.labels.length > 0; })"""))
    pg.locator('.toggle-password').click()
    check('show password', pg.get_attribute('input[name=password]', 'type') == 'text')

    nav = try_login(pg, 'una.user', 'Wrong-Passw0rd-1')
    wrong = pg.inner_text('body')
    check('wrong password', 'Invalid username or password!' in wrong)
    check('name kept, password not', pg.input_value('input[name=username]') == 'una.user' and pg.input_value('input[name=password]') == '')
    check('failed login: answered with a redirect', nav.request.method == 'GET', nav.request.method)
    try_login(pg, 'nobody.here', 'Wrong-Passw0rd-1')
    check('unknown name: same answer', 'Invalid username or password!' in pg.inner_text('body'))
    try_login(pg, 'dora.off', 'Wrong-Passw0rd-1')
    check('deactivated + wrong password: same answer', 'Invalid username or password!' in pg.inner_text('body'))
    try_login(pg, 'dora.off', USER_PW)
    check('deactivated + right password: told', 'deactivated' in pg.inner_text('body').lower() and 'generator.php' not in pg.url)
    pg.goto(BASE + '/index.php')
    token = pg.evaluate("document.querySelector('#loginForm input[name=csrf_token]').value")
    resp = pg.request.post(BASE + '/index.php', form={'username': 'una.user', 'password': USER_PW, 'csrf_token': 'x' + token[1:]})
    check('login: CSRF refused', 'invalid session' in resp.text() and 'generator' not in resp.url)
    db("DELETE FROM rate_limits")

    pg.goto(BASE + '/index.php?timeout=1')
    check('timeout notice', 'Your session has expired' in pg.inner_text('body'))
    before = sid(ctx)
    try_login(pg, 'una.user', USER_PW)
    check('signed in', 'generator.php' in pg.url)
    check('new session id after signing in', before != '' and sid(ctx) != before)
    pg.goto(BASE + '/index.php')
    check('signed in: login page skipped', 'generator.php' in pg.url)
    check('success logged', db("SELECT COUNT(*) FROM login_attempts WHERE username='una.user' AND successful=1")[0][0] >= 1)

    # ------------------------------------------------------------- limits
    ctx.clear_cookies()
    db("DELETE FROM rate_limits")
    for i in range(6):
        try_login(pg, 'una.user', 'Wrong-Passw0rd-%d' % i)
    try_login(pg, 'una.user', USER_PW)
    check('account limit: even the right password waits', 'generator.php' not in pg.url
          and 'Too many failed attempts for this account' in pg.inner_text('body'), pg.inner_text('body')[:200])
    db("DELETE FROM rate_limits")
    db("UPDATE users SET failed_login_attempts=0, account_locked_until=NULL")
    for i in range(11):
        try_login(pg, 'name%d' % i, 'Wrong-Passw0rd-1')
    check('address limit', 'Too many login attempts' in pg.inner_text('body'))
    db("DELETE FROM rate_limits")

    # -------------------------------------------------- registration link
    pg.goto(BASE + '/index.php')
    check('no sign-up link while switched off', pg.locator('a[href="register.php"]').count() == 0)
    db("INSERT OR REPLACE INTO system_settings (setting_key, setting_value) VALUES ('allow_registration', '1')")
    pg.goto(BASE + '/index.php')
    check('sign-up link when allowed', pg.locator('a[href="register.php"]').count() == 1)

    pg.set_viewport_size({'width': 420, 'height': 800})
    pg.goto(BASE + '/index.php')
    check('phone: no sideways scrolling', pg.evaluate('document.documentElement.scrollWidth <= window.innerWidth + 1'))

    check('no console errors', not errors, errors[:5])
    check('no requests to other servers', not external, sorted(set(external))[:5])
    br.close()

finish()
