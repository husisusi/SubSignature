"""User management (admin_users.php): administrators only, the numbers above the
list, the list itself (own account, imported accounts, names stay text), new
password (policy, never for the own account), role, activate / deactivate,
delete (with the user's signatures, the question names them), CSRF, the layout of
the number tiles, dialogs and the translated page."""
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import *  # noqa: E402,F401,F403
from playwright.sync_api import sync_playwright  # noqa: E402

errors = []
external = []
dialogs = []
answer = {'accept': True}
XSS = '<img src=x onerror=alert(1)>'


def csrf(pg):
    return pg.evaluate("(document.querySelector('meta[name=csrf-token]') || {}).content || ''")


def row_of(pg, username):
    return pg.locator('tbody tr', has=pg.get_by_text(username, exact=True)).first


def uid(name):
    return db("SELECT id FROM users WHERE username=?", name)[0][0]


def verify(name, password):
    h = db("SELECT password_hash FROM users WHERE username=?", name)[0][0]
    return subprocess.run(['php', '-r', 'exit(password_verify($argv[1], $argv[2]) ? 0 : 1);', password, h]).returncode == 0


with sync_playwright() as p:
    br = launch(p)
    ctx = br.new_context(viewport={'width': 1400, 'height': 900}, locale='en-US')
    pg = ctx.new_page()
    watch(pg, errors, external)

    def on_dialog(d):
        dialogs.append((d.type, d.message))
        d.accept() if answer['accept'] else d.dismiss()
    pg.on('dialog', on_dialog)

    install(pg)
    add_user('ada.user', 'user')
    add_user('tess.tech', 'technician')
    add_user('olga.admin', 'admin')
    add_user('ivan.inactive', 'user')
    db("UPDATE users SET is_active=0 WHERE username='ivan.inactive'")
    db("UPDATE users SET full_name=?, auth_source='ldap' WHERE username='ada.user'", XSS)
    for i in range(3):
        db("INSERT INTO user_signatures (user_id, name, role, email, phone) VALUES (?, ?, 'Dev', ?, '+49 30 1')",
           uid('ada.user'), 'Ada %d' % i, 'ada%d@example.com' % i)

    for who in ('ada.user', 'tess.tech'):
        login(pg, who, USER_PW)
        pg.goto(BASE + '/admin_users.php')
        check(who + ': refused', 'admin_users.php' not in pg.url, pg.url)
    login(pg)
    pg.goto(BASE + '/admin_users.php')

    # --------------------------------------------------------------- numbers
    tiles = pg.locator('.stat-card').all_inner_texts()
    text = ' | '.join(t.replace('\n', ' ') for t in tiles)
    for label, value in (('Total Users', 5), ('Active Users', 4), ('Administrators', 2), ('Technicians', 1), ('Inactive', 1)):
        check('tile %s = %d' % (label, value), any(label.lower() in t.lower() and str(value) in t for t in tiles), text)
    overlap = pg.evaluate("""() => Array.from(document.querySelectorAll('.stat-card')).some(card => {
        const icon = card.querySelector('i'); const value = card.querySelector('.stat-value');
        if (!icon || !value) return false;
        const a = icon.getBoundingClientRect(), b = value.getBoundingClientRect();
        return !(a.right <= b.left || b.right <= a.left || a.bottom <= b.top || b.bottom <= a.top);
    })""")
    check('tiles: icons do not cover the numbers', not overlap)

    # ------------------------------------------------------------------ list
    me = row_of(pg, 'admin')
    check('own account marked', 'you' in me.inner_text().lower())
    check('own account: no actions on itself', me.locator('[data-post]').count() == 0)
    ada = row_of(pg, 'ada.user')
    check('imported account marked', 'LDAP' in ada.inner_text())
    check('names stay text', pg.locator('main img[src=x]').count() == 0 and XSS in ada.inner_text())
    check('inactive shown', 'inactive' in row_of(pg, 'ivan.inactive').inner_text().lower())

    # ---------------------------------------------------------- new password
    tess = row_of(pg, 'tess.tech')
    tess.locator('button[title="Reset Password"]').click()
    check('password dialog opens', pg.is_visible('#resetModal'))
    check('password dialog names the user', 'tess.tech' in pg.inner_text('#resetModal'))
    pg.fill('#new_password', 'short')
    with pg.expect_navigation():
        pg.locator('#resetModal button[type=submit]').click()
    check('weak password refused', 'Password too weak' in pg.inner_text('main') and verify('tess.tech', USER_PW))
    db("UPDATE users SET failed_login_attempts=4, account_locked_until=datetime('now','+1 hour') WHERE username='tess.tech'")
    row_of(pg, 'tess.tech').locator('button[title="Reset Password"]').click()
    pg.fill('#new_password', 'New-Passw0rd-42')
    with pg.expect_navigation():
        pg.locator('#resetModal button[type=submit]').click()
    check('password set', 'Password successfully reset for user tess.tech' in pg.inner_text('main') and verify('tess.tech', 'New-Passw0rd-42'))
    check('lock lifted', db("SELECT failed_login_attempts, account_locked_until FROM users WHERE username='tess.tech'")[0] == (0, None))
    row_of(pg, 'tess.tech').locator('button[title="Reset Password"]').click()
    check('password field: not sent to spell checkers', pg.get_attribute('#new_password', 'spellcheck') == 'false')
    pg.keyboard.press('Escape')
    check('dialog closes with Escape', not pg.is_visible('#resetModal'))
    if pg.is_visible('#resetModal'):
        pg.locator('#resetModal button', has_text='Cancel').click()

    token = csrf(pg)
    resp = pg.request.post(BASE + '/admin_users.php', form={'action': 'reset_password', 'user_id': str(uid('admin')),
                                                            'new_password': 'Other-Passw0rd-1', 'csrf_token': token})
    check('own password not set here', verify('admin', ADMIN_PW) and 'You cannot change your own account here.' in resp.text())
    if not verify('admin', ADMIN_PW):  # old behaviour: put the password back and sign in again
        h = subprocess.check_output(['php', '-r', 'echo password_hash($argv[1], PASSWORD_DEFAULT);', ADMIN_PW]).decode()
        db("UPDATE users SET password_hash=? WHERE username='admin'", h)
        login(pg)
        pg.goto(BASE + '/admin_users.php')
        token = csrf(pg)

    # ------------------------------------------------------------------ role
    row_of(pg, 'tess.tech').locator('button[title="Change role"]').click()
    check('role dialog shows the current role', pg.input_value('#role_select') == 'technician')
    pg.select_option('#role_select', 'user')
    with pg.expect_navigation():
        pg.locator('#roleModal button[type=submit]').click()
    check('role changed', db("SELECT role FROM users WHERE username='tess.tech'")[0][0] == 'user')
    check('role change logged', db("SELECT COUNT(*) FROM security_events WHERE event_type='ADMIN_ROLE_CHANGED' AND details LIKE '%tess.tech%'")[0][0] == 1)
    resp = pg.request.post(BASE + '/admin_users.php', form={'action': 'set_role', 'role': 'root', 'user_id': str(uid('tess.tech')), 'csrf_token': token})
    check('unknown role refused', 'Invalid role.' in resp.text() and db("SELECT role FROM users WHERE username='tess.tech'")[0][0] == 'user')
    for action in ('deactivate', 'delete', 'set_role'):
        resp = pg.request.post(BASE + '/admin_users.php', form={'action': action, 'role': 'user', 'user_id': str(uid('admin')), 'csrf_token': token})
        check('own account: ' + action + ' refused', 'You cannot change your own account here.' in resp.text())
    check('still an active administrator', db("SELECT role, is_active FROM users WHERE username='admin'")[0] == ('admin', 1))

    # ---------------------------------------------------- (de)activate, delete
    dialogs.clear()
    answer['accept'] = False
    row_of(pg, 'olga.admin').locator('button[title="Deactivate"]').click()
    pg.wait_for_timeout(300)
    check('deactivate asks first', dialogs and db("SELECT is_active FROM users WHERE username='olga.admin'")[0][0] == 1)
    answer['accept'] = True
    with pg.expect_navigation():
        row_of(pg, 'olga.admin').locator('button[title="Deactivate"]').click()
    check('deactivated', db("SELECT is_active FROM users WHERE username='olga.admin'")[0][0] == 0)
    with pg.expect_navigation():
        row_of(pg, 'olga.admin').locator('button[title="Activate"]').click()
    check('activated', db("SELECT is_active FROM users WHERE username='olga.admin'")[0][0] == 1)

    dialogs.clear()
    answer['accept'] = False
    row_of(pg, 'ada.user').locator('button[title="Delete"]').click()
    pg.wait_for_timeout(300)
    check('delete names user and signatures', dialogs and 'ada.user' in dialogs[-1][1] and '3' in dialogs[-1][1], dialogs)
    answer['accept'] = True
    with pg.expect_navigation():
        row_of(pg, 'ada.user').locator('button[title="Delete"]').click()
    check('deleted with the signatures', db("SELECT COUNT(*) FROM users WHERE username='ada.user'")[0][0] == 0
          and db("SELECT COUNT(*) FROM user_signatures WHERE email LIKE 'ada%@example.com'")[0][0] == 0)

    resp = pg.request.post(BASE + '/admin_users.php', form={'action': 'delete', 'user_id': str(uid('olga.admin'))})
    check('CSRF refused', resp.status == 403 and db("SELECT COUNT(*) FROM users WHERE username='olga.admin'")[0][0] == 1, resp.status)
    resp = pg.request.post(BASE + '/admin_users.php', form={'action': 'delete', 'user_id': '99999', 'csrf_token': token})
    check('unknown user', 'User not found.' in resp.text())

    # ------------------------------------------------------ language, mobile
    ctx.add_cookies([{'name': 'subsig_lang', 'value': 'de', 'url': BASE}])
    pg.goto(BASE + '/admin_users.php')
    main = pg.inner_text('main')
    check('German: no English leftovers', 'YOU' not in main and 'Never' not in main, main[:300])
    ctx.clear_cookies(name='subsig_lang')
    pg.set_viewport_size({'width': 420, 'height': 900})
    pg.goto(BASE + '/admin_users.php')
    check('phone: no sideways scrolling of the page', pg.evaluate('document.documentElement.scrollWidth <= window.innerWidth + 1'))

    check('no console errors', not errors, errors[:5])
    check('no requests to other servers', not external, sorted(set(external))[:5])
    br.close()

finish()
