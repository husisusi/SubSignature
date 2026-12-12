"""Registration (register.php): public sign-up only when switched on, its checks
(username, password policy, matching passwords, duplicates in any case), the
status of new accounts, a public sign-up can never choose a role or status, the
limit for attempts, the password helpers, and the "Create user" form of the
administrators (role, status, answers with a redirect)."""
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import *  # noqa: E402,F401,F403
from playwright.sync_api import sync_playwright  # noqa: E402

errors = []
external = []
dialogs = []
PW = 'Fresh-Passw0rd-7'


def setting(key, value):
    db("INSERT OR REPLACE INTO system_settings (setting_key, setting_value) VALUES (?, ?)", key, value)


def fill(pg, username, password=PW, confirm=None, email='', full_name=''):
    pg.fill('#username', username)
    pg.fill('#email', email)
    pg.fill('#full_name', full_name)
    pg.fill('#password', password)
    pg.fill('#confirm_password', password if confirm is None else confirm)


def submit(pg):
    with pg.expect_navigation() as nav:
        pg.locator('#regForm button[type=submit]').click()
    pg.wait_for_load_state()
    return nav.value


def user(name):
    rows = db("SELECT role, is_active, email, full_name FROM users WHERE username=?", name)
    return rows[0] if rows else None


with sync_playwright() as p:
    br = launch(p)
    ctx = br.new_context(viewport={'width': 1400, 'height': 900}, locale='en-US')
    pg = ctx.new_page()
    watch(pg, errors, external)
    pg.on('dialog', lambda d: (dialogs.append(d.message), d.accept()))

    install(pg)
    add_user('tess.tech', 'technician')
    pg.context.clear_cookies()

    # ------------------------------------------------------------ switched off
    pg.goto(BASE + '/register.php')
    check('off: back to the login page', 'register.php' not in pg.url, pg.url)
    setting('allow_registration', '1')
    setting('default_user_active', '0')
    pg.goto(BASE + '/register.php')
    check('on: form shown', pg.locator('#regForm').count() == 1)

    # ------------------------------------------------------- browser helpers
    pg.fill('#password', 'abc')
    weak = pg.inner_text('#strengthText')
    pg.fill('#password', 'Abcdefgh1!')
    strong = pg.inner_text('#strengthText')
    check('strength shown', weak != strong and weak.strip() != '' and strong.strip() != '', (weak, strong))
    toggle = pg.locator('.toggle-password').first
    toggle.click()
    check('show password', pg.get_attribute('#password', 'type') == 'text')
    toggle.click()
    check('hide password', pg.get_attribute('#password', 'type') == 'password')
    check('toggle reachable by keyboard', pg.evaluate("document.querySelector('.toggle-password').tagName") == 'BUTTON')

    fill(pg, 'max.mismatch', confirm='Other-Passw0rd-7')
    pg.locator('#regForm button[type=submit]').click()
    pg.wait_for_timeout(300)
    check('mismatch stopped in the browser', 'Passwords do not match' in pg.inner_text('body') and user('max.mismatch') is None)

    # ----------------------------------------------------------- server checks
    for name, password, message in (('ab', PW, 'Username must be 3-64 characters'),
                                    ('bad name!', PW, 'Username must be 3-64 characters'),
                                    ('weak.pw', 'weakpass', 'Password too weak')):
        pg.goto(BASE + '/register.php')
        pg.evaluate("document.getElementById('username').removeAttribute('pattern')")
        fill(pg, name, password=password)
        submit(pg)
        check('refused: ' + message, message in pg.inner_text('body') and user(name) is None)
    pg.goto(BASE + '/register.php')
    fill(pg, 'Admin', email='new@example.com')
    submit(pg)
    check('duplicate in other capitals refused', 'Username or Email already exists.' in pg.inner_text('body') and user('Admin') is None)
    pg.goto(BASE + '/register.php')
    fill(pg, 'another', email='ADMIN@example.com')
    submit(pg)
    check('duplicate email refused', 'Username or Email already exists.' in pg.inner_text('body'))

    # ---------------------------------------------- a public sign-up (inactive)
    db("DELETE FROM rate_limits")  # five refused tries above count as attempts
    pg.goto(BASE + '/register.php')
    fill(pg, 'nina.new', email='nina@example.com', full_name='<b>Nina</b>')
    pg.evaluate("""() => { const f = document.getElementById('regForm');
        for (const [n, v] of [['new_role', 'admin'], ['user_status', '1']]) {
            const i = document.createElement('input'); i.type = 'hidden'; i.name = n; i.value = v; f.appendChild(i); } }""")
    nav = submit(pg)
    check('created, waits for approval', 'Please wait for administrator approval.' in pg.inner_text('body'))
    check('public: always a normal, inactive user', user('nina.new') == ('user', 0, 'nina@example.com', '<b>Nina</b>'), user('nina.new'))
    check('answered with a redirect (reload sends nothing)', nav.request.method == 'GET', nav.request.method)
    setting('default_user_active', '1')
    pg.goto(BASE + '/register.php')
    fill(pg, 'otto.open')
    submit(pg)
    check('active setting: can log in at once', 'You can log in immediately.' in pg.inner_text('body') and user('otto.open')[1] == 1)

    # --------------------------------------------------------------- attempts
    pg.goto(BASE + '/register.php')
    token = pg.evaluate("document.querySelector('input[name=csrf_token]').value")
    last = None
    for i in range(6):
        last = pg.request.post(BASE + '/register.php', form={'csrf_token': token, 'username': 'flood%d' % i, 'password': 'x', 'confirm_password': 'y'})
    check('too many attempts: 429', last.status == 429 and 'Too many registration attempts' in last.text(), last.status)
    check('too many attempts: shown as a page', '<html' in last.text().lower())
    db("DELETE FROM rate_limits")

    # ------------------------------------------------------ logged-in visitors
    login(pg, 'tess.tech', USER_PW)
    pg.goto(BASE + '/register.php')
    check('signed in: no sign-up form', 'register.php' not in pg.url, pg.url)
    pg.goto(BASE + '/register.php?admin=1')
    check('technician: cannot create users', 'register.php' not in pg.url, pg.url)

    # ------------------------------------------------------ administrators
    login(pg)
    pg.goto(BASE + '/register.php?admin=1')
    check('create form for administrators', pg.locator('#new_role').count() == 1 and pg.locator('#user_status').count() == 1)
    check('status preselected from the setting', pg.input_value('#user_status') == '1')
    fill(pg, 'tom.tech', email='tom@example.com', full_name='Tom Tech')
    pg.select_option('#new_role', 'technician')
    pg.select_option('#user_status', '0')
    nav = submit(pg)
    check('created by administrator', 'User tom.tech created successfully.' in pg.inner_text('main'))
    check('role and status as chosen', user('tom.tech') == ('technician', 0, 'tom@example.com', 'Tom Tech'), user('tom.tech'))
    check('admin create: redirect', nav.request.method == 'GET', nav.request.method)
    check('links back and to another', pg.locator('main a[href="admin_users.php"]').count() >= 1
          and pg.locator('main a[href="register.php?admin=1"]').count() >= 1)
    check('logged', db("SELECT COUNT(*) FROM security_events WHERE event_type='USER_CREATED_BY_ADMIN' AND details LIKE '%tom.tech%'")[0][0] == 1)
    token = pg.evaluate("document.querySelector('input[name=csrf_token]').value")
    resp = pg.request.post(BASE + '/register.php?admin=1', form={'csrf_token': token, 'username': 'root.role', 'password': PW,
                                                                 'confirm_password': PW, 'new_role': 'root'})
    check('unknown role refused', 'Invalid role.' in resp.text() and user('root.role') is None)
    resp = pg.request.post(BASE + '/register.php?admin=1', form={'username': 'no.csrf', 'password': PW, 'confirm_password': PW})
    check('CSRF refused', resp.status == 403 and user('no.csrf') is None, resp.status)

    ctx.add_cookies([{'name': 'subsig_lang', 'value': 'de', 'url': BASE}])
    pg.goto(BASE + '/register.php?admin=1')
    pg.fill('#password', 'Abcdefgh1!')
    check('German strength text', pg.inner_text('#strengthText').strip() not in ('Weak', 'Fair', 'Good', 'Strong'), pg.inner_text('#strengthText'))

    check('no console errors', not errors, errors[:5])
    check('no requests to other servers', not external, sorted(set(external))[:5])
    br.close()

finish()
