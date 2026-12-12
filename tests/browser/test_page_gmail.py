"""Gmail connector page, without contacting Google: who may open it, the status,
the settings (domains, public address, switching on only with key and domain),
the service-account key (checked, stored encrypted, never shown, deleted again),
the local preview, managed mailboxes (forget, restore offered only with a saved
original), and that test and synchronisation ask / stay off while switched off."""
import json
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import *  # noqa: E402,F401,F403
from playwright.sync_api import sync_playwright  # noqa: E402

errors = []
external = []
dialogs = []
answer = {'accept': True}
WORK = tempfile.mkdtemp(prefix='subsig-gmail-')


def setting(key):
    rows = db("SELECT setting_value FROM system_settings WHERE setting_key=?", key)
    return rows[0][0] if rows else None


def write(name, text):
    path = os.path.join(WORK, name)
    with open(path, 'w') as f:
        f.write(text)
    return path


def rsa_pem(bits):
    return subprocess.check_output(['php', '-r', '$k = openssl_pkey_new(["private_key_bits" => (int)$argv[1], "private_key_type" => OPENSSL_KEYTYPE_RSA]);'
                                    ' openssl_pkey_export($k, $pem); echo $pem;', str(bits)]).decode()


def key_file(name, **fields):
    data = {'type': 'service_account', 'project_id': 'demo-project', 'private_key_id': 'abcdef0123456789',
            'client_email': 'subsig-sync@demo-project.iam.gserviceaccount.com', 'client_id': '123456789012345678901'}
    data.update(fields)
    return write(name, json.dumps(data))


def upload_key(pg, path):
    pg.goto(BASE + '/admin_gmail.php')
    pg.set_input_files('#sa_key', path)
    with pg.expect_navigation():
        pg.locator('form button', has_text='Upload key').click()
    return pg.inner_text('main')


def save_settings(pg, enabled, domains, base=''):
    pg.goto(BASE + '/admin_gmail.php')
    pg.locator('input[name=enabled]').set_checked(enabled)
    pg.fill('#domains', domains)
    pg.fill('#image_base_url', base)
    with pg.expect_navigation():
        pg.locator('form button', has_text='Save').first.click()
    return pg.inner_text('main')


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
    add_user('gm.user', 'user')
    add_user('gm.tech', 'technician')
    for who in ('gm.user', 'gm.tech'):
        login(pg, who, USER_PW)
        pg.goto(BASE + '/admin_gmail.php')
        check(who + ': refused', 'admin_gmail.php' not in pg.url, pg.url)
    login(pg)

    # ---------------------------------------------------------------- status
    pg.goto(BASE + '/admin_gmail.php')
    status = pg.inner_text('main')
    check('off by default', setting('gmail_enabled') in (None, '0') and re.search(r'connector:\s*off\b', status.lower()))
    check('no key yet', 'not uploaded' in status.lower())
    check('test and sync disabled while off', pg.locator('button', has_text='Test connection').is_disabled()
          and pg.locator('button', has_text='Synchronise now').is_disabled())
    check('hint while off', 'Switch the connector on to test or synchronise.' in status)

    # -------------------------------------------------------------- settings
    text = save_settings(pg, True, 'example.com\nEXAMPLE.org', 'https://sig.example.com/subsig/')
    check('switching on needs a key', 'Upload the service-account key first.' in text and setting('gmail_enabled') == '0')
    check('domains stored', setting('gmail_domains') == 'example.com\nexample.org', setting('gmail_domains'))
    check('public address stored', setting('gmail_image_base_url') == 'https://sig.example.com/subsig/', setting('gmail_image_base_url'))
    text = save_settings(pg, False, 'example.com', 'http://sig.example.com/')
    check('public address must be https', 'must be an https:// address' in text and setting('gmail_image_base_url') == 'https://sig.example.com/subsig/')
    text = save_settings(pg, False, 'example.com', '')
    check('saved', 'Gmail settings saved.' in text and setting('gmail_image_base_url') == '')

    # -------------------------------------------------------------- the key
    check('not JSON refused', 'not valid JSON' in upload_key(pg, write('bad.json', 'hello')))
    check('other key types refused', 'type must be "service_account"' in upload_key(pg, key_file('t.json', type='authorized_user', private_key=rsa_pem(2048))))
    check('other accounts refused', 'no valid client_email' in upload_key(pg, key_file('e.json', client_email='me@gmail.com', private_key=rsa_pem(2048))))
    check('short keys refused', 'at least 2048 bits' in upload_key(pg, key_file('s.json', private_key=rsa_pem(1024))))
    pem = rsa_pem(2048)
    text = upload_key(pg, key_file('good.json', private_key=pem))
    check('key stored', 'Service-account key stored (encrypted): subsig-sync@demo-project.iam.gserviceaccount.com' in text, text[:300])
    stored = setting('gmail_service_account') or ''
    check('stored encrypted', stored != '' and 'PRIVATE KEY' not in stored and 'subsig-sync' not in stored)
    page = pg.content()
    check('key never shown', 'PRIVATE KEY' not in page and pem.splitlines()[1] not in page)
    check('client ID for the delegation shown', '123456789012345678901' in pg.inner_text('main'))

    text = save_settings(pg, True, '', '')
    check('switching on needs a domain', 'Enter at least one Google Workspace domain.' in text and setting('gmail_enabled') == '0')
    text = save_settings(pg, True, 'example.com', '')
    check('switched on', setting('gmail_enabled') == '1' and 'Gmail settings saved.' in text
          and re.search(r'connector:\s*on\b', pg.inner_text('main').lower()))
    check('test and sync enabled', not pg.locator('button', has_text='Test connection').is_disabled()
          and not pg.locator('button', has_text='Synchronise now').is_disabled())

    # synchronising asks first (answer "no": Google is not contacted)
    answer['accept'] = False
    dialogs.clear()
    pg.locator('button', has_text='Synchronise now').click()
    pg.wait_for_timeout(400)
    check('sync asks first', dialogs and 'Write the signatures to Gmail now?' in dialogs[-1][1], dialogs)
    check('cancelled: nothing ran', 'admin_gmail.php' in pg.url and setting('gmail_last_run') in (None, ''))
    answer['accept'] = True

    # --------------------------------------------------- preview (local only)
    admin = db("SELECT id FROM users WHERE username='admin'")[0][0]
    db("INSERT INTO user_signatures (user_id, name, role, email, phone, template) VALUES (?, 'Alex Admin', 'Admin', 'admin@example.com', '+49 30 1', 'signature_default.html')", admin)
    db("INSERT INTO user_signatures (user_id, name, role, email, phone, template) VALUES (?, 'Outside', 'X', 'someone@other.test', '+49 30 1', 'signature_default.html')", admin)
    pg.goto(BASE + '/admin_gmail.php')
    with pg.expect_navigation():
        pg.locator('a', has_text='Preview (Google is not contacted)').click()
    prev = pg.inner_text('#preview') if pg.locator('#preview').count() else ''
    check('preview lists the allowed domain', 'admin@example.com' in prev, prev[:300])
    check('preview leaves other domains out', 'someone@other.test' not in prev)
    check('preview marks new mailboxes', 'new' in prev.lower(), prev[:400])

    # ----------------------------------------------------- managed mailboxes
    db("INSERT INTO gmail_mailboxes (email, signature_id, sent_sha256, backup_html, backup_saved_at, last_status, last_message, synced_at) "
       "VALUES ('kept@example.com', 1, 'x', '<p>old</p>', datetime('now'), 'ok', '', datetime('now'))")
    db("INSERT INTO gmail_mailboxes (email, signature_id, sent_sha256, backup_html, backup_saved_at, last_status, last_message, synced_at) "
       "VALUES ('nobackup@example.com', 1, 'x', NULL, NULL, 'error', 'Mailbox not found', datetime('now'))")
    pg.goto(BASE + '/admin_gmail.php')
    kept = pg.locator('tbody tr', has=pg.locator('td', has_text='kept@example.com')).first
    nob = pg.locator('tbody tr', has=pg.locator('td', has_text='nobackup@example.com')).first
    check('mailboxes listed', kept.count() == 1 and nob.count() == 1)
    check('restore offered with a saved original', kept.locator('button', has_text='Restore original').count() == 1)
    check('no restore without original', nob.locator('button', has_text='Restore original').count() == 0)
    check('last message shown', 'Mailbox not found' in nob.inner_text())
    answer['accept'] = False
    nob.locator('button', has_text='Forget').click()
    pg.wait_for_timeout(300)
    check('forget asks first', db("SELECT COUNT(*) FROM gmail_mailboxes WHERE email='nobackup@example.com'")[0][0] == 1)
    answer['accept'] = True
    with pg.expect_navigation():
        pg.locator('tbody tr', has=pg.locator('td', has_text='nobackup@example.com')).first.locator('button', has_text='Forget').click()
    check('forgotten', db("SELECT COUNT(*) FROM gmail_mailboxes WHERE email='nobackup@example.com'")[0][0] == 0
          and 'is no longer managed' in pg.inner_text('main'))

    # ------------------------- while off, the server itself refuses Google
    token_csrf = pg.evaluate("document.querySelector('meta[name=csrf-token]').content")
    db("UPDATE system_settings SET setting_value='0' WHERE setting_key='gmail_enabled'")
    for action, extra in [('test', {'address': 'admin@example.com'}), ('sync', {}), ('restore', {'email': 'kept@example.com'})]:
        resp = pg.request.post(BASE + '/admin_gmail.php', form=dict(extra, action=action, csrf_token=token_csrf))
        check('off: ' + action + ' refused by the server', 'The Gmail connector is switched off.' in resp.text())
    check('off: nothing was recorded', setting('gmail_last_run') in (None, '')
          and db("SELECT COUNT(*) FROM gmail_mailboxes WHERE email='kept@example.com'")[0][0] == 1)
    pg.goto(BASE + '/admin_gmail.php')
    check('off: no restore offered', pg.locator('button', has_text='Restore original').count() == 0)
    db("UPDATE system_settings SET setting_value='1' WHERE setting_key='gmail_enabled'")

    resp = pg.request.post(BASE + '/admin_gmail.php', form={'action': 'forget', 'email': 'nobody@example.com', 'csrf_token': token_csrf})
    check('forgetting an unknown mailbox is not reported as done', 'is no longer managed' not in resp.text()
          and 'nobody@example.com is not managed by SubSignature.' in resp.text())

    # The busy state of "Test connection" - the request is answered here by the
    # test itself, so Google is not contacted.
    pg.goto(BASE + '/admin_gmail.php')
    seen = []

    def hold(route):
        seen.append(route.request.post_data or '')
        route.fulfill(status=204, body='')
    pg.route('**/admin_gmail.php', lambda route: hold(route) if route.request.method == 'POST' else route.continue_())
    pg.fill('#test_address', 'admin@example.com')
    btn = pg.locator('button', has_text='Test connection')
    btn.click()
    pg.wait_for_timeout(300)
    check('test: button busy', pg.locator('form[data-busy] button[aria-busy=true]').count() == 1
          and pg.locator('form[data-busy] button[aria-busy=true]').is_disabled())
    check('test: form sent once with CSRF', len(seen) == 1 and 'csrf_token=' in seen[0] and 'action=test' in seen[0], seen)
    pg.unroute('**/admin_gmail.php')

    # ------------------------------------------------------------ CSRF, key
    resp = pg.request.post(BASE + '/admin_gmail.php', form={'action': 'delete_key'})
    check('CSRF refused', resp.status == 403 and (setting('gmail_service_account') or '') != '', resp.status)
    pg.goto(BASE + '/admin_gmail.php')
    with pg.expect_navigation():
        pg.locator('button', has_text='Delete key').click()
    check('key deleted, connector off', (setting('gmail_service_account') or '') == '' and setting('gmail_enabled') == '0'
          and 'not uploaded' in pg.inner_text('main').lower(), (setting('gmail_service_account'), setting('gmail_enabled'), pg.inner_text('main')[:300]))

    check('no console errors', not errors, errors[:5])
    check('no requests to other servers', not external, sorted(set(external))[:5])
    br.close()

finish()
