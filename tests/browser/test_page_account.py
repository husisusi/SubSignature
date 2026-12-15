"""Account pages: My Profile (own details, an administrator editing another
account, nobody else may), Change Password (current password, policy, attempt
limit, other sessions end, this one stays) and About (technical details for
administrators only). Names stay text, every form needs CSRF and answers with a
redirect, the password helpers work with the keyboard."""
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import *  # noqa: E402,F401,F403
from playwright.sync_api import sync_playwright  # noqa: E402

errors = []
external = []
XSS = '<img src=x onerror=alert(1)>'
NEW_PW = 'Changed-Passw0rd-9'


def csrf(pg):
    return pg.evaluate("(document.querySelector('input[name=csrf_token]') || {}).value || ''")


def verify(name, password):
    h = db("SELECT password_hash FROM users WHERE username=?", name)[0][0]
    return subprocess.run(['php', '-r', 'exit(password_verify($argv[1], $argv[2]) ? 0 : 1);', password, h]).returncode == 0


def submit(pg, selector='main form button[type=submit]'):
    with pg.expect_navigation() as nav:
        pg.locator(selector).first.click()
    pg.wait_for_load_state()
    return nav.value


def change(pg, current, new, confirm=None):
    pg.goto(BASE + '/change_password.php')
    pg.fill('#current_password', current)
    pg.fill('#new_password', new)
    pg.fill('#confirm_password', new if confirm is None else confirm)
    return submit(pg)


with sync_playwright() as p:
    br = launch(p)
    ctx = br.new_context(viewport={'width': 1400, 'height': 900}, locale='en-US')
    pg = ctx.new_page()
    watch(pg, errors, external)
    pg.on('dialog', lambda d: d.accept())

    install(pg)
    uid = add_user('una.user', 'user')
    tid = add_user('tim.tech', 'technician')
    other = add_user('otto.other', 'user')
    for i in range(2):
        db("INSERT INTO user_signatures (user_id, name, email) VALUES (?, 'Una', ?)", uid, 'una%d@example.com' % i)

    # ------------------------------------------------------------ own profile
    login(pg, 'una.user', USER_PW)
    pg.goto(BASE + '/profile.php')
    main = pg.inner_text('main')
    check('own profile', 'una.user' in main and pg.input_value('#email') == 'una.user@example.com')
    check('number of signatures', '2' in pg.inner_text('.profile-card'))

    # Own-address rule (2.1.1, on by default): a user cannot change the own address.
    check('own-address rule: address read-only with hint', pg.locator('#email[readonly]').count() == 1
          and 'managed by an administrator' in pg.inner_text('main'))
    pg.fill('#full_name', 'Una Renamed')
    submit(pg)
    check('own-address rule: name still saved', db("SELECT full_name, email FROM users WHERE id=?", uid)[0] == ('Una Renamed', 'una.user@example.com'))
    resp = pg.request.post(BASE + '/profile.php', form={'update_profile': '1', 'csrf_token': csrf(pg), 'full_name': 'Una', 'email': 'boss@example.com'})
    check('own-address rule: address change refused by the server', 'managed by an administrator' in resp.text()
          and db("SELECT full_name, email FROM users WHERE id=?", uid)[0] == ('Una Renamed', 'una.user@example.com'))

    # With the rule off the user manages the address as before.
    db("UPDATE system_settings SET setting_value='0' WHERE setting_key='signature_own_address_only'")
    pg.goto(BASE + '/profile.php')
    check('rule off: address editable', pg.locator('#email[readonly]').count() == 0)
    pg.fill('#full_name', XSS)
    pg.fill('#email', 'Una.New@example.com')
    nav = submit(pg)
    check('saved', 'Profile updated successfully!' in pg.inner_text('main')
          and db("SELECT full_name, email FROM users WHERE id=?", uid)[0] == (XSS, 'Una.New@example.com'))
    check('answered with a redirect', nav.request.method == 'GET', nav.request.method)
    check('name stays text', pg.locator('img[src=x]').count() == 0 and XSS in pg.inner_text('.profile-card'))
    pg.fill('#email', 'not-an-address')
    pg.evaluate("document.getElementById('email').type = 'text'")
    submit(pg)
    check('invalid address refused', 'Invalid email address!' in pg.inner_text('main')
          and db("SELECT email FROM users WHERE id=?", uid)[0][0] == 'Una.New@example.com')
    pg.goto(BASE + '/profile.php')
    pg.fill('#email', 'OTTO.OTHER@example.com')
    submit(pg)
    check('address of another account refused', 'already used by another account' in pg.inner_text('main'))
    db("UPDATE system_settings SET setting_value='1' WHERE setting_key='signature_own_address_only'")

    token = csrf(pg)
    pg.request.post(BASE + '/profile.php', form={'update_profile': '1', 'csrf_token': token, 'full_name': 'Una', 'email': 'Una.New@example.com',
                                                 'role': 'admin', 'username': 'root', 'is_active': '0'})
    check('only name and address can be changed', db("SELECT username, role, is_active FROM users WHERE id=?", uid)[0] == ('una.user', 'user', 1))
    resp = pg.request.post(BASE + '/profile.php', form={'update_profile': '1', 'full_name': 'No CSRF'})
    check('CSRF refused', resp.status == 403 and db("SELECT full_name FROM users WHERE id=?", uid)[0][0] == 'Una', resp.status)

    # ----------------------------------------------------- other accounts
    for who, pw in (('una.user', USER_PW), ('tim.tech', USER_PW)):
        login(pg, who, pw)
        pg.goto(BASE + '/profile.php?user_id=%d' % other)
        check(who + ': cannot open another profile', 'otto.other' not in pg.inner_text('main'))
        resp = pg.request.post(BASE + '/profile.php?user_id=%d' % other,
                               form={'update_profile': '1', 'csrf_token': csrf(pg), 'full_name': 'Hacked', 'email': 'x@example.com'})
        check(who + ': cannot change another profile', db("SELECT full_name FROM users WHERE id=?", other)[0][0] in (None, ''))
    check('attempts logged', db("SELECT COUNT(*) FROM security_events WHERE event_type='UNAUTHORIZED_ACCESS'")[0][0] >= 2)

    login(pg)
    pg.goto(BASE + '/profile.php?user_id=%d' % other)
    check('admin: banner', 'otto.other' in pg.inner_text('main') and pg.locator('main a[href="admin_users.php"]').count() >= 1)
    pg.fill('#full_name', 'Otto Other')
    submit(pg)
    check('admin: other account saved', db("SELECT full_name FROM users WHERE id=?", other)[0][0] == 'Otto Other'
          and 'Admin Mode' in pg.inner_text('main'))
    check('admin: stays on that account', 'otto.other' in pg.inner_text('main'))
    check('admin: change logged', db("SELECT COUNT(*) FROM security_events WHERE event_type='ADMIN_PROFILE_EDIT'")[0][0] == 1)
    pg.goto(BASE + '/profile.php?user_id=99999')
    check('admin: unknown account', 'admin_users.php' in pg.url and 'User not found.' in pg.inner_text('main'))

    ctx.add_cookies([{'name': 'subsig_lang', 'value': 'de', 'url': BASE}])
    pg.goto(BASE + '/profile.php?user_id=%d' % other)
    check('German: no English leftovers', 'Never' not in pg.inner_text('main'))
    ctx.clear_cookies(name='subsig_lang')

    # ------------------------------------------------------------- password
    login(pg, 'una.user', USER_PW)
    pg.goto(BASE + '/change_password.php')
    check('fields for password managers', pg.get_attribute('#current_password', 'autocomplete') == 'current-password'
          and pg.get_attribute('#new_password', 'autocomplete') == 'new-password')
    toggle = pg.locator('[data-toggle-password="new_password"], .toggle-password').first
    check('show/hide is a button', toggle.evaluate('el => el.tagName') == 'BUTTON')
    pg.fill('#new_password', 'abc')
    weak = pg.inner_text('#strengthText')
    pg.fill('#new_password', 'Abcdefgh1!xyz')
    check('strength hint', weak != pg.inner_text('#strengthText'))

    pg.goto(BASE + '/change_password.php')
    pg.fill('#current_password', USER_PW)
    pg.fill('#new_password', NEW_PW)
    pg.fill('#confirm_password', 'Other-Passw0rd-1')
    pg.locator('main form button[type=submit]').click()
    pg.wait_for_timeout(400)
    check('mismatch stopped in the browser', 'change_password.php' in pg.url and 'New passwords do not match!' in pg.inner_text('body')
          and verify('una.user', USER_PW))
    resp = pg.request.post(BASE + '/change_password.php', form={'csrf_token': csrf(pg), 'current_password': USER_PW,
                                                                'new_password': NEW_PW, 'confirm_password': 'Other-Passw0rd-1'})
    check('mismatch refused by the server', 'New passwords do not match!' in resp.text() and verify('una.user', USER_PW))
    for current, new, confirm, message in ((USER_PW, 'weakpass', None, 'Password too weak'),
                                           (USER_PW, USER_PW, None, 'must differ from the current one'),
                                           (USER_PW, 'A1' + 'b' * 80, None, '72')):
        change(pg, current, new, confirm)
        check('refused: ' + message, message in pg.inner_text('main') and verify('una.user', USER_PW), pg.inner_text('main')[:200])

    if not verify('una.user', USER_PW):  # old behaviour: the long password was taken - put the old one back
        h = subprocess.check_output(['php', '-r', 'echo password_hash($argv[1], PASSWORD_DEFAULT);', USER_PW]).decode()
        db("UPDATE users SET password_hash=? WHERE username='una.user'", h)
        login(pg, 'una.user', USER_PW)
    db("DELETE FROM rate_limits")

    # second browser session of the same user: ends with the change
    ctx2 = br.new_context(viewport={'width': 1200, 'height': 800}, locale='en-US')
    pg2 = ctx2.new_page()
    login(pg2, 'una.user', USER_PW)
    nav = change(pg, USER_PW, NEW_PW)
    check('changed', 'Password successfully changed!' in pg.inner_text('main') and verify('una.user', NEW_PW))
    check('change: redirect', nav.request.method == 'GET', nav.request.method)
    pg.goto(BASE + '/generator.php')
    check('this session stays signed in', 'generator.php' in pg.url)
    pg2.goto(BASE + '/generator.php')
    check('other session ended', 'generator.php' not in pg2.url, pg2.url)
    ctx2.close()

    for i in range(5):
        change(pg, 'Wrong-Passw0rd-%d' % i, 'Another-Passw0rd-1')
    check('wrong current password refused', 'Current password is incorrect!' in pg.inner_text('main') or 'Too many attempts' in pg.inner_text('main'))
    change(pg, NEW_PW, 'Another-Passw0rd-1')
    check('attempts limited per account', 'Too many attempts' in pg.inner_text('main') and verify('una.user', NEW_PW))
    resp = pg.request.post(BASE + '/change_password.php', form={'current_password': NEW_PW, 'new_password': 'X-Passw0rd-1', 'confirm_password': 'X-Passw0rd-1'})
    check('password: CSRF refused', resp.status == 403, resp.status)

    # ---------------------------------------------------------------- about
    pg.goto(BASE + '/about.php')
    about = pg.inner_text('main')
    version = re.search(r"define\('APP_VERSION', '([^']+)'\)", open(os.path.join(APP, 'includes', 'bootstrap.php')).read()).group(1)
    check('version shown', 'Version ' + version in about, version)
    check('user: no server details', 'PHP Version' not in about and 'Server API' not in about)
    check('release date not out of date', 'Nov 2026' not in about)
    link = pg.locator('main a[href^="https://github.com/"]')
    check('outside link without referrer', 'noreferrer' in (link.get_attribute('rel') or ''))
    login(pg)
    pg.goto(BASE + '/about.php')
    check('admin: server details', 'PHP Version' in pg.inner_text('main'))

    pg.set_viewport_size({'width': 420, 'height': 900})
    for page in ('profile.php', 'change_password.php', 'about.php'):
        pg.goto(BASE + '/' + page)
        check(page + ': no sideways scrolling on phones', pg.evaluate('document.documentElement.scrollWidth <= window.innerWidth + 1'))

    check('no console errors', not errors, errors[:5])
    check('no requests to other servers', not external, sorted(set(external))[:5])
    br.close()

finish()
