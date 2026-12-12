"""API tokens: who may open the page, creating tokens (label, expiry, permissions -
the token is shown exactly once and only its hash is stored), the list with its
states (active, expired, revoked), revoking and deleting, wrong input, CSRF, that a
label never becomes markup, copying the new token, the layout on small screens and
the translated list."""
import hashlib
import os
import re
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
    return pg.evaluate("(document.querySelector('meta[name=csrf-token]') || {}).content"
                       " || (document.querySelector('input[name=csrf_token]') || {}).value || ''")


def row_of(pg, label):
    return pg.locator('tbody tr', has=pg.locator('td', has_text=label)).first


def create(pg, label, days='90', scopes=('signatures:read',)):
    pg.goto(BASE + '/admin_api.php')
    pg.fill('#label', label)
    pg.select_option('#expires_days', days)
    for box in pg.locator('input[name="scope[]"]').all():
        box.set_checked(box.get_attribute('value') in scopes)
    with pg.expect_navigation():
        pg.locator('form button[type=submit]', has_text='Generate').click()
    pg.wait_for_load_state()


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
    add_user('api.user', 'user')
    add_user('api.tech', 'technician')

    login(pg, 'api.user', USER_PW)
    pg.goto(BASE + '/admin_api.php')
    check('user: refused', 'admin_api.php' not in pg.url, pg.url)
    login(pg, 'api.tech', USER_PW)
    pg.goto(BASE + '/admin_api.php')
    check('technician: opens', 'admin_api.php' in pg.url)
    login(pg)

    pg.goto(BASE + '/admin_api.php')
    check('API address shown', '/api/v1/' in pg.inner_text('main'))
    check('empty list', 'No tokens yet.' in pg.inner_text('main'))
    check('read permission preselected', pg.is_checked('input[name="scope[]"][value="signatures:read"]')
          and not pg.is_checked('input[name="scope[]"][value="status:write"]'))
    check('90 days preselected', pg.input_value('#expires_days') == '90')

    # ---------------------------------------------------------------- create
    create(pg, 'Windows rollout')
    text = pg.inner_text('main')
    check('created', 'Token created. Copy it now, it will not be shown again.' in text)
    shown = re.findall(r'ssg_[0-9a-f]{64}', text)
    check('token shown once', len(shown) == 1, shown)
    token = shown[0] if shown else ''
    row = db("SELECT token_hash, token_prefix, scope, expires_at FROM api_tokens WHERE label='Windows rollout'")
    check('only the hash is stored', row and row[0][0] == hashlib.sha256(token.encode()).hexdigest() and token not in str(row), row)
    check('prefix stored', row and row[0][1] == token[:10])
    check('permission stored', row and row[0][2] == 'signatures:read')
    days_left = db("SELECT CAST(julianday(?) - julianday('now') AS INTEGER)", row[0][3])[0][0] if row and row[0][3] else -1
    check('expires in 90 days', days_left in (89, 90), days_left)
    pg.reload()
    check('not shown again', not re.findall(r'ssg_[0-9a-f]{64}', pg.inner_text('main')))
    r = row_of(pg, 'Windows rollout')
    check('listed with prefix', token[:10] in r.inner_text() and token[10:20] not in r.inner_text())
    check('listed as active', 'active' in r.inner_text().lower())
    check('permission named', 'Read signatures' in r.inner_text())

    create(pg, 'Status only', days='0', scopes=('signatures:read', 'status:write'))
    row = db("SELECT scope, expires_at FROM api_tokens WHERE label='Status only'")
    check('both permissions', row and set(row[0][0].split(',')) == {'signatures:read', 'status:write'}, row)
    check('never expires', row and row[0][1] is None, row)
    check('"never" shown', 'never' in row_of(pg, 'Status only').inner_text().lower())

    create(pg, XSS, days='30')
    check('label stays text', pg.locator('main img[src=x]').count() == 0 and XSS in pg.inner_text('main'))

    # ---------------------------------------------------------- wrong input
    token_csrf = csrf(pg)
    for form, message in [
        ({'label': '', 'expires_days': '90', 'scope[]': 'signatures:read'}, 'Please enter a label'),
        ({'label': 'X', 'expires_days': '7', 'scope[]': 'signatures:read'}, 'Invalid expiry.'),
        ({'label': 'X', 'expires_days': '90'}, 'Please choose at least one permission.'),
        ({'label': 'X', 'expires_days': '90', 'scope[]': 'admin:all'}, 'Please choose at least one permission.'),
    ]:
        resp = pg.request.post(BASE + '/admin_api.php', form=dict(form, csrf_token=token_csrf, action='create'))
        check('refused: ' + message, message in resp.text())
    check('nothing created by wrong input', db("SELECT COUNT(*) FROM api_tokens")[0][0] == 3)
    resp = pg.request.post(BASE + '/admin_api.php', form={'action': 'create', 'label': 'CSRF', 'expires_days': '90', 'scope[]': 'signatures:read'})
    check('CSRF refused', resp.status == 403 and db("SELECT COUNT(*) FROM api_tokens WHERE label='CSRF'")[0][0] == 0, resp.status)

    # ------------------------------------------------------ states, revoke
    db("UPDATE api_tokens SET expires_at = datetime('now', '-1 day') WHERE label='Status only'")
    pg.goto(BASE + '/admin_api.php')
    check('expired shown', 'expired' in row_of(pg, 'Status only').inner_text().lower())
    answer['accept'] = False
    row_of(pg, 'Windows rollout').locator('button', has_text='Revoke').click()
    pg.wait_for_timeout(300)
    check('revoke asks first', dialogs and 'Revoke this token?' in dialogs[-1][1]
          and db("SELECT revoked_at FROM api_tokens WHERE label='Windows rollout'")[0][0] is None)
    answer['accept'] = True
    with pg.expect_navigation():
        row_of(pg, 'Windows rollout').locator('button', has_text='Revoke').click()
    check('revoked', 'Token revoked.' in pg.inner_text('main')
          and db("SELECT revoked_at FROM api_tokens WHERE label='Windows rollout'")[0][0] is not None)
    r = row_of(pg, 'Windows rollout')
    check('revoked shown, no second revoke', 'revoked' in r.inner_text().lower() and r.locator('button', has_text='Revoke').count() == 0)

    with pg.expect_navigation():
        row_of(pg, 'Windows rollout').locator('button', has_text='Delete').click()
    check('deleted', 'Token deleted.' in pg.inner_text('main') and db("SELECT COUNT(*) FROM api_tokens WHERE label='Windows rollout'")[0][0] == 0)

    # deleting an active token says that agents lose access
    dialogs.clear()
    answer['accept'] = False
    row_of(pg, XSS).locator('button', has_text='Delete').click()
    pg.wait_for_timeout(300)
    check('delete of an active token warns', dialogs and 'lose access immediately' in dialogs[-1][1], dialogs)
    answer['accept'] = True

    # ------------------------------------------------- copy the new token
    ctx.grant_permissions(['clipboard-read', 'clipboard-write'], origin=BASE)
    create(pg, 'Copy me')
    token = (re.findall(r'ssg_[0-9a-f]{64}', pg.inner_text('main')) or [''])[0]
    copy = pg.locator('#copyToken')
    check('copy button', copy.count() == 1 and copy.is_visible())
    if copy.count():
        copy.click()
        pg.wait_for_timeout(300)
        check('token copied', pg.evaluate('navigator.clipboard.readText()') == token and 'Token copied.' in pg.inner_text('#copyStatus'))

    # ---------------------------------------------- dates, mobile, language
    cell = row_of(pg, 'Copy me').locator('td').nth(3)
    check('dates on one line', cell.evaluate('el => { const r = document.createRange(); r.selectNodeContents(el); '
                                             'return new Set(Array.from(r.getClientRects()).map(x => Math.round(x.top))).size === 1; }'),
          cell.inner_text())
    scroll = pg.locator('main table').last.evaluate('t => [t.parentElement.scrollWidth, t.parentElement.clientWidth]')
    check('desktop: whole token table visible (no hidden buttons)', scroll[0] <= scroll[1] + 1, scroll)
    pg.set_viewport_size({'width': 420, 'height': 900})
    pg.goto(BASE + '/admin_api.php')
    label_w = pg.locator('#label').bounding_box()['width']
    select_w = pg.locator('#expires_days').bounding_box()['width']
    check('mobile: fields usable', label_w > 250 and select_w > 250, (label_w, select_w))
    pg.set_viewport_size({'width': 1400, 'height': 900})
    create(pg, 'Forever', days='0')
    ctx.add_cookies([{'name': 'subsig_lang', 'value': 'de', 'url': BASE}])
    pg.goto(BASE + '/admin_api.php')
    forever = row_of(pg, 'Forever').inner_text()
    check('"never" translated', 'nie' in forever and 'never' not in forever.lower(), forever)
    ctx.clear_cookies(name='subsig_lang')

    check('no console errors', not errors, errors[:5])
    check('no requests to other servers', not external, sorted(set(external))[:5])
    br.close()

finish()
