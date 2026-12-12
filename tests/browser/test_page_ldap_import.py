"""LDAP import page: who may open it, saving the settings (password stored
encrypted, never shown, never carried to another server), the directory-type and
encryption helpers, the preview of a directory result (counts, selection, filter,
sorting, target and template), importing the selected entries with a tag, expired
and foreign previews, cancel, deleting the configuration.

No LDAP server is needed: the preview is read from a prepared preview file, exactly
like the page does after "Preview import"."""
import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import *  # noqa: E402,F401,F403
from playwright.sync_api import sync_playwright  # noqa: E402

errors = []
external = []
dialogs = []
answer = {'accept': True}
TMP = os.path.join(DATA, 'tmp')
LDAP_EXT = subprocess.run(['php', '-r', 'echo function_exists("ldap_connect") ? 1 : 0;'],
                          stdout=subprocess.PIPE, text=True).stdout.strip() == '1'


def setting(key):
    rows = db("SELECT setting_value FROM system_settings WHERE setting_key=?", 'ldap_' + key)
    return rows[0][0] if rows else None


def row(idx, name, email, key, role='Engineer', phone='+49 30 1234567', action='pending', reason=''):
    return {'idx': idx, 'action': action, 'reason': reason, 'dn': 'CN=%s,OU=Staff,DC=example,DC=com' % key,
            'username': email.split('@')[0], 'email': email, 'name': name, 'role': role, 'phone': phone,
            'mobile': None, 'custom': None, 'key': key, 'user_id': 0, 'user': '', 'sig_id': 0}


def write_plan(token, admin_id, rows, age=0):
    os.makedirs(TMP, exist_ok=True)
    path = os.path.join(TMP, 'ldap_plan_%s.json' % token)
    with open(path, 'w') as f:
        json.dump({'admin_id': admin_id, 'created': int(time.time()) - age, 'plan': {'rows': rows, 'truncated': False}}, f)
    return path


def csrf(pg):
    return pg.evaluate("(document.querySelector('meta[name=csrf-token]') || {}).content"
                       " || (document.querySelector('input[name=csrf_token]') || {}).value || ''")


def open_plan(pg, token, target='auto', template=''):
    """Shows a stored preview, as the page does after "Update preview"."""
    pg.goto(BASE + '/admin_ldap.php')
    with pg.expect_navigation():
        pg.evaluate("""([token, target, template, csrf]) => {
            const f = document.createElement('form');
            f.method = 'POST'; f.action = 'admin_ldap.php';
            const add = (n, v) => { const i = document.createElement('input'); i.type = 'hidden'; i.name = n; i.value = v; f.appendChild(i); };
            add('csrf_token', csrf); add('action', 'retarget'); add('plan_token', token);
            add('target', target); add('template', template); add('apply_template', '0'); add('selected', '');
            document.body.appendChild(f); f.submit();
        }""", [token, target, template, csrf(pg)])
    pg.wait_for_load_state()


def stats(pg):
    out = {}
    for box in pg.locator('.stat-box').all():
        parts = box.inner_text().strip().split('\n')
        out[parts[-1].strip().lower()] = parts[0].strip()
    return out


def counter(pg):
    return pg.inner_text('#selectedCount').strip()


def visible_rows(pg):
    return [r for r in pg.locator('#planTable tbody tr').all() if r.is_visible()]


def check_row(pg, name, on=True):
    pg.locator('#planTable tbody tr', has=pg.locator('td', has_text=name)).first.locator('.row-check').set_checked(on)


with sync_playwright() as p:
    br = launch(p)
    ctx = br.new_context(viewport={'width': 1400, 'height': 900}, locale='en-US')
    pg = ctx.new_page()
    watch(pg, errors, external)

    def on_dialog(d):
        dialogs.append(d.message)
        d.accept() if answer['accept'] else d.dismiss()
    pg.on('dialog', on_dialog)

    install(pg)
    admin = db("SELECT id FROM users WHERE username='admin'")[0][0]
    anna = add_user('ldap.anna', 'user')
    ben = add_user('ldap.ben', 'user')
    cara = add_user('ldap.cara', 'user')
    xss = add_user('ldap.xss', 'user')
    add_user('ldap.tech', 'technician')

    # ------------------------------------------------------------- access
    login(pg, 'ldap.anna', USER_PW)
    pg.goto(BASE + '/admin_ldap.php')
    check('normal user: page refused', 'admin_ldap.php' not in pg.url, pg.url)
    login(pg, 'ldap.tech', USER_PW)
    pg.goto(BASE + '/admin_ldap.php')
    check('technician: page opens', 'admin_ldap.php' in pg.url and pg.locator('#ldapForm').count() == 1, pg.url)
    login(pg)
    pg.goto(BASE + '/admin_ldap.php')
    check('tab of the section is current', pg.locator('.section-tabs a[aria-current=page][href="admin_ldap.php"]').count() == 1)
    check('test / preview buttons follow the PHP extension',
          pg.locator('button[name=action][value=test]').is_disabled() == (not LDAP_EXT)
          and pg.locator('button[name=action][value=preview]').is_disabled() == (not LDAP_EXT))
    check('extension warning only without the extension', (pg.locator('.warn-box').count() > 0) == (not LDAP_EXT))

    # ------------------------------------------------------- form helpers
    pg.select_option('#preset', 'openldap')
    check('preset fills the filter', pg.input_value('#user_filter') == '(objectClass=inetOrgPerson)', pg.input_value('#user_filter'))
    check('preset fills attributes', pg.input_value('#attr_username') == 'uid' and pg.input_value('#attr_id') == 'entryUUID')
    check('port default for LDAPS', pg.input_value('#port') == '636')
    pg.select_option('#encryption', 'starttls')
    check('STARTTLS switches the port', pg.input_value('#port') == '389', pg.input_value('#port'))
    pg.select_option('#encryption', 'ldaps')
    check('LDAPS switches back', pg.input_value('#port') == '636')

    # --------------------------------------------------------------- save
    pg.fill('#host', 'dc01.example.com')
    pg.fill('#bind_dn', 'svc-subsig@example.com')
    pg.fill('#bind_pass', 'Directory-Secret-42')
    pg.fill('#base_dn', 'OU=Staff,DC=example,DC=com')
    pg.fill('#attr_custom', 'department')
    with pg.expect_navigation():
        pg.click('button[name=action][value=save]')
    check('saved', 'LDAP settings saved.' in pg.inner_text('main'))
    check('host stored', setting('host') == 'dc01.example.com')
    check('custom attribute stored', setting('attr_custom') == 'department')
    stored_pw = setting('bind_pass') or ''
    check('password stored encrypted', stored_pw != '' and 'Directory-Secret-42' not in stored_pw)
    check('password never shown', pg.input_value('#bind_pass') == '' and 'Directory-Secret-42' not in pg.content())
    check('placeholder says the password is kept', 'unchanged' in (pg.get_attribute('#bind_pass', 'placeholder') or '').lower())

    # Changing the server without typing the password again is refused.
    pg.fill('#host', 'dc02.example.com')
    with pg.expect_navigation():
        pg.click('button[name=action][value=save]')
    check('other server needs the password again', 'enter the bind password again' in pg.inner_text('main'))
    check('stored host unchanged', setting('host') == 'dc01.example.com')
    check('entered value kept in the form', pg.input_value('#host') == 'dc02.example.com')
    pg.goto(BASE + '/admin_ldap.php')
    pg.fill('#host', 'ldaps://dc01.example.com')
    with pg.expect_navigation():
        pg.click('button[name=action][value=save]')
    check('invalid host refused', 'Host must be a plain host name' in pg.inner_text('main'))
    pg.goto(BASE + '/admin_ldap.php')
    pg.fill('#user_filter', 'objectClass=person')
    with pg.expect_navigation():
        pg.click('button[name=action][value=save]')
    check('invalid filter refused', 'valid LDAP filter' in pg.inner_text('main'))

    if not LDAP_EXT:
        resp = pg.request.post(BASE + '/admin_ldap.php', form={'csrf_token': csrf(pg), 'action': 'preview'})
        check('preview without the extension explained', 'extension is not installed' in resp.text())

    # ------------------------------------------------------------ preview
    db("INSERT INTO user_signatures (user_id, name, role, email, phone, template, source, ldap_key) VALUES "
       "(?, 'Ben Example', 'Engineer', 'ldap.ben@example.com', '+49 30 1234567', 'signature_default.html', 'ldap', 'k-ben')", ben)
    db("INSERT INTO user_signatures (user_id, name, role, email, phone, template, source, ldap_key) VALUES "
       "(?, 'Cara Example', 'Trainee', 'ldap.cara@example.com', '+49 30 1234567', 'signature_default.html', 'ldap', 'k-cara')", cara)
    rows = [
        row(0, 'Anna Example', 'ldap.anna@example.com', 'k-anna'),
        row(1, 'Ben Example', 'ldap.ben@example.com', 'k-ben'),
        row(2, 'Cara Example', 'ldap.cara@example.com', 'k-cara'),
        row(3, 'Dan Nobody', 'dan.nobody@example.com', 'k-dan'),
        row(4, 'Broken Entry', '', 'k-broken', action='skip', reason='Missing or invalid email address'),
        row(5, '<img src=x onerror=alert(1)>', 'ldap.xss@example.com', 'k-xss'),
    ]
    token = 'a' * 32
    plan = write_plan(token, admin, rows)
    open_plan(pg, token)
    s = stats(pg)
    check('preview: 6 entries', s.get('directory entries') == '6', s)
    check('preview: 2 new', s.get('new signatures') == '2', s)
    check('preview: 1 to update', s.get('to update') == '1', s)
    check('preview: 1 unchanged', s.get('unchanged') == '1', s)
    check('preview: 2 skipped', s.get('skipped') == '2', s)
    check('preview: no user for unknown address', 'No active user with this email address' in pg.inner_text('#planTable'))
    check('markup in a name stays text', pg.locator('main img[src=x]').count() == 0 and '<img src=x' in pg.inner_text('#planTable'))
    check('nothing selected at first', pg.locator('#planTable .row-check:checked').count() == 0)
    check('import disabled while nothing is selected', pg.locator('#applyBtn').is_disabled())
    check('counter', counter(pg) == '0 of 6 selected', counter(pg))
    check('skipped rows cannot be selected', pg.locator('#planTable tr[data-action=skip] .row-check:disabled').count() == 2)
    check('assigned user shown', 'ldap.anna' in pg.inner_text('#planTable'))

    pg.click('[data-select=changes]')
    check('only new and changed', counter(pg) == '3 of 6 selected', counter(pg))
    check('import enabled', not pg.locator('#applyBtn').is_disabled())
    pg.click('[data-select=all]')
    check('select all (not the skipped ones)', counter(pg) == '4 of 6 selected', counter(pg))
    pg.click('[data-select=none]')
    check('deselect all', counter(pg) == '0 of 6 selected', counter(pg))
    pg.fill('#planFilter', 'cara')
    check('filter shows matching rows', len(visible_rows(pg)) == 1, len(visible_rows(pg)))
    pg.click('[data-select=all]')
    check('select all only takes visible rows', counter(pg) == '1 of 6 selected', counter(pg))
    pg.fill('#planFilter', '')
    check('filter cleared', len(visible_rows(pg)) == 6)
    pg.click('[data-select=none]')

    pg.click('#planTable [data-sort-col="2"]')
    names = [r.locator('td').nth(2).inner_text().strip() for r in pg.locator('#planTable tbody tr').all()]
    check('sort by name', names[:3] == ['<img src=x onerror=alert(1)>', 'Anna Example', 'Ben Example'], names)
    check('sort direction shown', pg.get_attribute('#planTable th[data-col="2"]', 'aria-sort') == 'ascending')
    pg.click('#planTable [data-sort-col="2"]')
    check('sort descending', pg.get_attribute('#planTable th[data-col="2"]', 'aria-sort') == 'descending')
    check_row(pg, 'Anna Example')
    pg.click('#planTable [data-sort-col="1"]')
    check('selection survives sorting', counter(pg) == '1 of 6 selected', counter(pg))

    # target and template refresh the preview (the directory is not asked again)
    with pg.expect_navigation():
        pg.select_option('#planTarget', str(admin))
    pg.wait_for_load_state()
    s = stats(pg)
    check('fixed target: all valid entries go to that user', s.get('new signatures') == '5' and s.get('skipped') == '1', s)
    with pg.expect_navigation():
        pg.select_option('#planTarget', 'auto')
    pg.wait_for_load_state()
    with pg.expect_navigation():
        pg.select_option('#planTemplate', 'signature_pro.html')
    pg.wait_for_load_state()
    check('template kept in the preview', pg.input_value('#planTemplate') == 'signature_pro.html')
    with pg.expect_navigation():
        pg.locator('#planApplyTemplate').check()
    pg.wait_for_load_state()
    check('applying the template counts existing ones as changed', stats(pg).get('to update') == '2', stats(pg))
    with pg.expect_navigation():
        pg.locator('#planApplyTemplate').uncheck()
    pg.wait_for_load_state()

    # ------------------------------------------------------------- import
    pg.select_option('select[name=tag]', '__new__')
    pg.fill('input[name=tag_new]', 'Directory')
    pg.click('[data-select=changes]')
    answer['accept'] = False
    pg.click('#applyBtn')
    pg.wait_for_timeout(300)
    check('import asks first', dialogs and 'Import 3 signatures now?' in dialogs[-1] and 'New: 2, to update: 1, unchanged: 0' in dialogs[-1],
          dialogs[-1:] if dialogs else None)
    check('cancelled: nothing written', db("SELECT COUNT(*) FROM user_signatures WHERE source='ldap'")[0][0] == 2)
    answer['accept'] = True
    with pg.expect_navigation():
        pg.click('#applyBtn')
    pg.wait_for_load_state()
    s = stats(pg)
    check('success panel', pg.locator('.import-success').count() == 1)
    check('success: 2 created, 1 updated', s.get('signatures created') == '2' and s.get('updated') == '1', s)
    check('anna imported with the template', db("SELECT COUNT(*) FROM user_signatures WHERE user_id=? AND source='ldap' AND template='signature_pro.html' AND ldap_key='k-anna'", anna)[0][0] == 1)
    check('cara updated', db("SELECT role FROM user_signatures WHERE user_id=?", cara)[0][0] == 'Engineer')
    check('ben untouched', db("SELECT COUNT(*) FROM user_signatures WHERE user_id=?", ben)[0][0] == 1)
    check('markup stored as plain text', db("SELECT name FROM user_signatures WHERE user_id=?", xss)[0][0] == '<img src=x onerror=alert(1)>')
    tag = db("SELECT id FROM signature_tags WHERE name='Directory'")
    check('tag created and used', tag and db("SELECT COUNT(*) FROM signature_tag_map WHERE tag_id=?", tag[0][0])[0][0] == 3, tag)
    check('preview file removed after the import', not os.path.exists(plan))
    check('link to the imported signatures', pg.locator('a[href="all_signatures.php?source=ldap"]').count() == 1)

    # --------------------------------------------------- expired / foreign
    open_plan(pg, token)
    check('used preview has expired', 'The preview has expired' in pg.inner_text('main'))
    write_plan('b' * 32, ben, rows)
    open_plan(pg, 'b' * 32)
    check('preview of another administrator refused', 'The preview has expired' in pg.inner_text('main'))
    write_plan('c' * 32, admin, rows, age=3600)
    open_plan(pg, 'c' * 32)
    check('old preview refused', 'The preview has expired' in pg.inner_text('main'))
    open_plan(pg, '../../secret')
    check('invalid token refused', 'The preview has expired' in pg.inner_text('main'))

    # -------------------------------------------------------------- cancel
    plan = write_plan('d' * 32, admin, rows)
    open_plan(pg, 'd' * 32)
    with pg.expect_navigation():
        pg.click('button[name=action][value=cancel]')
    check('cancel deletes the preview', not os.path.exists(plan))

    # --------------------------------------------------------------- CSRF
    resp = pg.request.post(BASE + '/admin_ldap.php', form={'action': 'reset_config'})
    check('CSRF: refused without token', resp.status == 403, resp.status)
    check('CSRF: settings kept', setting('host') == 'dc01.example.com')

    # --------------------------------------------------- delete the config
    pg.goto(BASE + '/admin_ldap.php')
    answer['accept'] = False
    pg.click('button[name=action][value=reset_config]')
    pg.wait_for_timeout(300)
    check('delete asks first', setting('host') == 'dc01.example.com')
    answer['accept'] = True
    plan = write_plan('e' * 32, admin, rows)
    with pg.expect_navigation():
        pg.click('button[name=action][value=reset_config]')
    check('configuration deleted', setting('host') is None and setting('bind_pass') is None)
    check('open previews deleted too', not os.path.exists(plan))
    check('form back to defaults', pg.input_value('#host') == '' and pg.input_value('#port') == '636')
    check('imported signatures kept', db("SELECT COUNT(*) FROM user_signatures WHERE source='ldap'")[0][0] == 4)

    check('no console errors', not errors, errors[:5])
    check('no requests to other servers', not external, sorted(set(external))[:5])
    br.close()

finish()
