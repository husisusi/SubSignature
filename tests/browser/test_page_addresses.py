"""Email address rules (2.1.1): users may only use the address of their own
account (generator, editing, switching on, CSV import, profile), and an address
that is already in use deactivates the older signatures - or only warns
(setting). Also the filters in All Signatures, the system status rows, the
settings, the security log and that technicians may use any address."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import *  # noqa: E402,F401,F403
from playwright.sync_api import sync_playwright  # noqa: E402

errors = []
external = []


def csrf(pg):
    return pg.get_attribute('meta[name=csrf-token]', 'content') or pg.evaluate(
        "(document.querySelector('input[name=csrf_token]') || {}).value || ''")


def active(where, *args):
    return db("SELECT COUNT(*) FROM user_signatures WHERE COALESCE(is_active, 1) <> 0 AND " + where, *args)[0][0]


def save_generator(pg, name):
    pg.goto(BASE + '/generator.php')
    pg.fill('#inp_name', name)
    pg.fill('#inp_role', 'Engineer')
    pg.fill('#inp_phone', '+49 30 1234567')
    with pg.expect_navigation():
        pg.click('form button[type=submit]:has-text("Save")')
    return pg.inner_text('main')


def setting(key, value):
    db("INSERT OR REPLACE INTO system_settings (setting_key, setting_value) VALUES (?, ?)", key, value)


with sync_playwright() as p:
    br = launch(p)
    ctx = br.new_context(viewport={'width': 1400, 'height': 900}, locale='en-US')
    pg = ctx.new_page()
    watch(pg, errors, external)
    pg.on('dialog', lambda d: d.accept())

    install(pg)
    uid = add_user('una.user', 'user')
    tid = add_user('tim.tech', 'technician')
    nomail = add_user('nora.nomail', 'user')
    db("UPDATE users SET email = '' WHERE id = ?", nomail)

    # ------------------------------------------------------------ settings
    login(pg)
    pg.goto(BASE + '/admin_config.php')
    check('settings: own-address rule on by default', pg.locator('input[name=signature_own_address_only]').is_checked())
    check('settings: duplicates deactivate by default', pg.input_value('#signature_duplicate_policy') == 'deactivate')
    check('settings finder lists the address rules', pg.locator('#settingsResults a[href="#cfg-addresses"]').count() == 1)

    # ------------------------------------------------------- generator: user
    login(pg, 'una.user', USER_PW)
    pg.goto(BASE + '/generator.php')
    check('user: address read-only = account address', pg.input_value('#inp_email') == 'una.user@example.com'
          and pg.locator('#inp_email[readonly]').count() == 1)
    token = csrf(pg)
    resp = pg.request.post(BASE + '/generator.php', form={'csrf_token': token, 'action': 'save', 'name': 'Boss', 'role': 'CEO',
                                                         'email': 'boss@example.com', 'phone': '+49 30 1234567', 'template': ''})
    check('user: another address refused by the server', 'own account (una.user@example.com)' in resp.text()
          and db("SELECT COUNT(*) FROM user_signatures WHERE email = 'boss@example.com'")[0][0] == 0)
    text = save_generator(pg, 'Una First')
    check('user: own address saved', 'Signature saved successfully!' in text and active("email = 'una.user@example.com'") == 1)
    text = save_generator(pg, 'Una Second')
    check('duplicate: older one deactivated, message', 'Older signatures with the same email address deactivated: 1.' in text, text[:300])
    check('duplicate: only the newest active', active("email = 'una.user@example.com'") == 1
          and active("name = 'Una Second'") == 1 and active("name = 'Una First'") == 0
          and db("SELECT COUNT(*) FROM user_signatures WHERE name = 'Una First'")[0][0] == 1)
    check('security log: duplicates deactivated',
          db("SELECT COUNT(*) FROM security_events WHERE event_type = 'SIGNATURE_DUPLICATES_DEACTIVATED'")[0][0] == 1)

    setting('signature_duplicate_policy', 'warn')
    text = save_generator(pg, 'Una Third')
    check('only warn: message, nothing deactivated', 'Note: other active signatures with the same email address: 1.' in text
          and active("email = 'una.user@example.com'") == 2, text[:300])
    setting('signature_duplicate_policy', 'deactivate')

    # Switching on a signature with another address (from before the rule) is refused.
    db("INSERT INTO user_signatures (user_id, name, role, email, phone, template, is_active) "
       "VALUES (?, 'Old Foreign', 'x', 'boss@example.com', '+49 30 1', 'signature_default.html', 0)", uid)
    foreign_id = db("SELECT id FROM user_signatures WHERE name = 'Old Foreign'")[0][0]
    pg.goto(BASE + '/all_signatures.php')
    check('user: no "another person\'s address" filter', pg.locator('select[name=status] option[value=foreign]').count() == 0)
    check('user: duplicate filter counts own duplicates', '(2)' in pg.locator('select[name=status] option[value=duplicate]').inner_text())
    resp = pg.request.post(BASE + '/all_signatures.php', form={'csrf_token': csrf(pg), 'action': 'set_active', 'id': str(foreign_id), 'active': '1'})
    check('user: switching on another address refused', active('id = ?', foreign_id) == 0)
    resp = pg.request.post(BASE + '/all_signatures.php', form={'csrf_token': csrf(pg), 'action': 'bulk_active', 'ids': str(foreign_id), 'active': '1'})
    check('user: bulk switching on another address refused', active('id = ?', foreign_id) == 0)

    # ------------------------------------------------------ user without address
    login(pg, 'nora.nomail', USER_PW)
    pg.goto(BASE + '/generator.php')
    check('no account address: hint', 'Your account has no email address' in pg.inner_text('main'))
    resp = pg.request.post(BASE + '/generator.php', form={'csrf_token': csrf(pg), 'action': 'save', 'name': 'Nora', 'role': 'R',
                                                         'email': 'nora@example.com', 'phone': '+49 30 1234567', 'template': ''})
    check('no account address: save refused', db("SELECT COUNT(*) FROM user_signatures WHERE user_id = ?", nomail)[0][0] == 0)

    # -------------------------------------------------- technician: any address
    login(pg, 'tim.tech', USER_PW)
    pg.goto(BASE + '/generator.php')
    check('technician: address editable', pg.locator('#inp_email[readonly]').count() == 0)
    pg.fill('#inp_email', 'Una.User@example.com')
    text = save_generator(pg, 'Una by Tech')
    check('technician: another address allowed, replaces the user\'s active ones', 'deactivated: 2' in text
          and active("email = 'una.user@example.com' COLLATE NOCASE") == 1 and active("name = 'Una by Tech'") == 1, text[:300])

    # Switching an older one on again makes it the active one (the other is deactivated).
    first = db("SELECT id FROM user_signatures WHERE name = 'Una First'")[0][0]
    pg.goto(BASE + '/all_signatures.php')
    with pg.expect_navigation():
        pg.evaluate("""(id) => { const f = document.createElement('form'); f.method = 'POST'; f.action = 'all_signatures.php';
            for (const [k, v] of Object.entries({csrf_token: document.querySelector('meta[name=csrf-token]').content,
                 action: 'set_active', id: String(id), active: '1'})) { const i = document.createElement('input'); i.type = 'hidden';
                 i.name = k; i.value = v; f.appendChild(i); } document.body.appendChild(f); f.submit(); }""", first)
    check('switch on: older one active again, message', active('id = ?', first) == 1 and active("name = 'Una by Tech'") == 0
          and 'deactivated: 1' in pg.inner_text('main'))

    # Bulk: of several selected with one address the newest stays active.
    ids = [r[0] for r in db("SELECT id FROM user_signatures WHERE email = 'una.user@example.com' COLLATE NOCASE ORDER BY id")]
    resp = pg.request.post(BASE + '/all_signatures.php', form={'csrf_token': csrf(pg), 'action': 'bulk_active',
                                                               'ids': ','.join(str(i) for i in ids), 'active': '1'})
    check('bulk switch on: newest stays active', active("email = 'una.user@example.com' COLLATE NOCASE") == 1
          and active('id = ?', max(ids)) == 1, [active('id = ?', i) for i in ids])

    # Editing an active signature to an address in use.
    db("INSERT INTO user_signatures (user_id, name, role, email, phone, template) VALUES (?, 'Tim', 'x', 'tim.tech@example.com', '+49 30 1', 'signature_default.html')", tid)
    tim_sig = db("SELECT id FROM user_signatures WHERE name = 'Tim'")[0][0]
    resp = pg.request.post(BASE + '/all_signatures.php', form={'csrf_token': csrf(pg), 'action': 'update_one', 'id': str(tim_sig),
                                                               'name': 'Tim', 'role': 'x', 'email': 'una.user@example.com', 'phone': '+49 30 1',
                                                               'template': 'signature_default.html'})
    check('edit to an address in use: the edited one stays, the other is deactivated',
          active('id = ?', tim_sig) == 1 and active("email = 'una.user@example.com' COLLATE NOCASE") == 1)

    # ----------------------------------------------------- staff filters + status
    setting('signature_duplicate_policy', 'warn')
    db("INSERT INTO user_signatures (user_id, name, role, email, phone, template) VALUES (?, 'Dup A', 'x', 'dup@example.com', '+49 30 1', 'signature_default.html')", tid)
    db("INSERT INTO user_signatures (user_id, name, role, email, phone, template) VALUES (?, 'Dup B', 'x', 'DUP@example.com', '+49 30 1', 'signature_default.html')", uid)
    db("UPDATE user_signatures SET is_active = 1 WHERE id = ?", foreign_id)
    login(pg)
    pg.goto(BASE + '/all_signatures.php?status=duplicate')
    names = pg.inner_text('#signatureListContainer')
    check('filter duplicate addresses (all accounts)', 'Dup A' in names and 'Dup B' in names and 'Old Foreign' not in names)
    pg.goto(BASE + '/all_signatures.php?status=foreign')
    names = pg.inner_text('#signatureListContainer')
    check('filter another person\'s address', 'Old Foreign' in names and 'Dup B' in names and 'Dup A' not in names)
    pg.goto(BASE + '/admin_config.php')
    status = pg.inner_text('#cfg-status')
    check('status: duplicate addresses (only warn = ok)', 'Duplicate email addresses' in status
          and pg.locator('#cfg-status tr', has_text='Duplicate email addresses').locator('.health-ok').count() == 1)
    check('status: another person\'s address warns', pg.locator('#cfg-status tr', has_text="another person's address").locator('.health-warn').count() == 1)

    # Settings: switching the rule off is logged; users may then use any address.
    pg.locator('input[name=signature_own_address_only]').uncheck()
    with pg.expect_navigation():
        pg.click('button:has-text("Save Configuration")')
    check('settings: rule off saved and logged', db("SELECT setting_value FROM system_settings WHERE setting_key = 'signature_own_address_only'")[0][0] == '0'
          and db("SELECT COUNT(*) FROM security_events WHERE event_type = 'ADDRESS_RULES_CHANGED'")[0][0] == 1)
    login(pg, 'una.user', USER_PW)
    pg.goto(BASE + '/generator.php')
    check('rule off: user address editable', pg.locator('#inp_email[readonly]').count() == 0)
    setting('signature_own_address_only', '1')

    # --------------------------------------------------------------- CSV (staff)
    setting('signature_duplicate_policy', 'deactivate')
    login(pg)
    import tempfile
    fd, path = tempfile.mkstemp(suffix='.csv')
    with os.fdopen(fd, 'w') as fh:
        fh.write('name,role,email,phone\nNew Una,Dev,una.user@example.com,+49 30 3333333\nNew Una 2,Dev,UNA.user@example.com,+49 30 3333334\n')
    pg.goto(BASE + '/csv_import.php')
    pg.set_input_files('input[type=file]', path)
    with pg.expect_navigation():
        pg.click('button:has-text("Preview")')
    table = pg.inner_text('.preview-table')
    check('csv preview: address in use noted', 'They will be deactivated.' in table and 'more than once in the file' in table, table[:400])
    with pg.expect_navigation():
        pg.locator('button:has-text("Confirm & Import")').first.click()
    text = pg.inner_text('main')
    check('csv result: deactivated older ones reported', 'Older signatures with the same email address deactivated' in text, text[:400])
    check('csv: only the last row stays active', active("email = 'una.user@example.com' COLLATE NOCASE") == 1
          and active("name = 'New Una 2'") == 1)

    pg.set_viewport_size({'width': 420, 'height': 900})
    pg.goto(BASE + '/admin_config.php#cfg-addresses')
    check('phone: no sideways scrolling', pg.evaluate('document.documentElement.scrollWidth <= window.innerWidth + 1'))

    check('no console errors', not errors, errors[:5])
    check('no requests to other servers', not external, sorted(set(external))[:5])
    br.close()

finish()
