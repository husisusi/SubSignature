"""System configuration (admin_config.php): administrators only, saving every
group of settings with its checks (other values are still saved), the SMTP
password (stored encrypted, never shown, kept when the field stays empty, can be
removed), the authentication switch, the test mail dialog (no mail server is
contacted: none is configured), the system status and CSRF."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import *  # noqa: E402,F401,F403
from playwright.sync_api import sync_playwright  # noqa: E402

errors = []
external = []
SECRET = 'Smtp-Secret-123'


def setting(key):
    rows = db("SELECT setting_value FROM system_settings WHERE setting_key=?", key)
    return rows[0][0] if rows else None


def switch(pg, name, on):
    box = pg.locator('input[type=checkbox][name=%s]' % name)
    if box.is_checked() != on:
        box.locator('xpath=..').click()  # the switch is drawn by its label


def save(pg):
    with pg.expect_navigation():
        pg.locator('button', has_text='Save Configuration').click()
    pg.wait_for_load_state()
    return pg.inner_text('main')


with sync_playwright() as p:
    br = launch(p)
    ctx = br.new_context(viewport={'width': 1400, 'height': 900}, locale='en-US')
    pg = ctx.new_page()
    watch(pg, errors, external)
    pg.on('dialog', lambda d: d.accept())

    install(pg)
    add_user('tess.tech', 'technician')
    login(pg, 'tess.tech', USER_PW)
    pg.goto(BASE + '/admin_config.php')
    check('technician: refused', 'admin_config.php' not in pg.url, pg.url)
    login(pg)
    pg.goto(BASE + '/admin_config.php')
    check('settings finder', pg.locator('#settingsFinder, [data-settings-finder], .settings-finder').count() >= 1)

    # ------------------------------------------------------------- general
    switch(pg, 'allow_registration', True)
    switch(pg, 'default_user_active', False)
    pg.select_option('select[name=default_language]', 'de')
    pg.fill('input[name=status_freshness_hours]', '12')
    pg.fill('input[name=status_device_retention_days]', '60')
    pg.select_option('select[name=api_log_mode]', 'errors')
    pg.fill('input[name=api_log_retention_days]', '14')
    pg.fill('textarea[name=image_embed_hosts]', 'cdn.example.com\nhttps://bad.example.com/x\nimg.example.org')
    pg.fill('input[name=company_company]', 'Example GmbH')
    pg.fill('input[name=company_website]', 'https://example.com')
    pg.fill('textarea[name=company_address]', 'Main Street 1\n10115 Berlin')
    pg.fill('textarea[name=company_disclaimer]', '<b>Legal</b>')
    pg.locator('input[name=required_role]').set_checked(False)
    pg.fill('input[name=custom_field_label]', 'Department')
    text = save(pg)
    check('image hosts: bad entry reported, rest saved', 'Ignored image hosts' in text and 'Other settings were saved.' in text, text[:300])
    expect = {'allow_registration': '1', 'default_user_active': '0', 'default_language': 'de', 'status_freshness_hours': '12',
              'status_device_retention_days': '60', 'api_log_mode': 'errors', 'api_log_retention_days': '14',
              'image_embed_hosts': 'cdn.example.com\nimg.example.org', 'company_company': 'Example GmbH',
              'company_website': 'https://example.com', 'company_address': 'Main Street 1\n10115 Berlin',
              'company_disclaimer': '<b>Legal</b>', 'required_role': '0', 'required_phone': '1', 'custom_field_label': 'Department'}
    for k, v in expect.items():
        check('saved: ' + k, setting(k) == v, (setting(k), v))
    ctx.add_cookies([{'name': 'subsig_lang', 'value': 'en', 'url': BASE}])
    pg.goto(BASE + '/admin_config.php')
    check('values shown again', pg.input_value('input[name=company_company]') == 'Example GmbH'
          and pg.input_value('textarea[name=company_disclaimer]') == '<b>Legal</b>' and pg.locator('main b', has_text='Legal').count() == 0)

    for field, value, message in (('status_freshness_hours', '0', 'between 1 and 168 hours'),
                                  ('status_device_retention_days', '999', 'between 1 and 365 days'),
                                  ('api_log_retention_days', '0', 'API log retention must be between 1 and 365')):
        pg.goto(BASE + '/admin_config.php')
        pg.evaluate("n => document.querySelector('[name=' + n + ']').removeAttribute('min') || document.querySelector('[name=' + n + ']').removeAttribute('max')", field)
        pg.fill('input[name=%s]' % field, value)
        text = save(pg)
        check('refused: ' + field, message in text and 'Other settings were saved.' in text, text[:200])
        check('refused: %s keeps the stored value' % field, setting(field) == expect[field], setting(field))
    pg.goto(BASE + '/admin_config.php')
    pg.evaluate("document.querySelector('[name=company_website]').type = 'text'")
    pg.fill('input[name=company_website]', 'javascript:alert(1)')
    text = save(pg)
    check('website must be http(s)', 'must start with http:// or https://' in text and setting('company_website') == '')

    # ---------------------------------------------------------------- SMTP
    pg.goto(BASE + '/admin_config.php')
    switch(pg, 'smtp_auth', False)
    check('auth off: user and password hidden', not pg.is_visible('input[name=smtp_pass]'))
    switch(pg, 'smtp_auth', True)
    check('auth on: shown', pg.is_visible('input[name=smtp_pass]'))
    pg.fill('input[name=smtp_host]', 'smtp.example.com')
    pg.fill('input[name=smtp_port]', '465')
    pg.select_option('select[name=smtp_secure]', 'ssl')
    pg.fill('input[name=smtp_user]', 'mailer')
    pg.fill('input[name=smtp_pass]', SECRET)
    pg.fill('input[name=smtp_from_email]', 'noreply@example.com')
    pg.fill('input[name=smtp_from_name]', 'Signatures')
    text = save(pg)
    check('SMTP saved', 'Configuration saved successfully.' in text, text[:200])
    stored = setting('smtp_pass') or ''
    check('password stored encrypted', stored != '' and SECRET not in stored)
    check('SMTP values', (setting('smtp_host'), setting('smtp_port'), setting('smtp_secure'), setting('smtp_user'), setting('smtp_from_email'))
          == ('smtp.example.com', '465', 'ssl', 'mailer', 'noreply@example.com'))
    check('password never shown', SECRET not in pg.content() and pg.input_value('input[name=smtp_pass]') == '')
    save(pg)
    check('empty field keeps the password', setting('smtp_pass') == stored)

    pg.goto(BASE + '/admin_config.php')
    for field, value in (('smtp_host', 'bad host;rm'), ('smtp_port', '70000'), ('smtp_from_email', 'not-an-address')):
        pg.evaluate("n => { const el = document.querySelector('[name=' + n + ']'); el.type = 'text'; }", field)
        pg.fill('input[name=%s]' % field, value)
    text = save(pg)
    check('SMTP checks', all(m in text for m in ('Invalid SMTP host name.', 'SMTP port must be between 1 and 65535.', 'Invalid sender email address.')), text[:300])
    check('SMTP: wrong values keep the stored ones', (setting('smtp_host'), setting('smtp_port'), setting('smtp_from_email'))
          == ('smtp.example.com', '465', 'noreply@example.com'), (setting('smtp_host'), setting('smtp_port'), setting('smtp_from_email')))

    remove = pg.locator('input[name=smtp_pass_remove]')
    check('stored password can be removed', remove.count() == 1)
    if remove.count():
        remove.set_checked(True)
        save(pg)
        check('password removed', (setting('smtp_pass') or '') == '')

    # --------------------------------------------------------- status, warning
    db("UPDATE system_settings SET setting_value='none' WHERE setting_key='smtp_secure'")
    db("UPDATE system_settings SET setting_value='1' WHERE setting_key='smtp_auth'")
    pg.goto(BASE + '/admin_config.php')
    status = pg.inner_text('#cfg-status')
    check('system status shown', 'PHP version' in status and 'Application version' in status)
    check('status warns: SMTP login without encryption', 'SMTP' in status and 'unencrypted' in status.lower(), status[-400:])

    # ------------------------------------------------------------ test mail
    pg.locator('button', has_text='Test Email').click()
    check('test mail dialog', pg.is_visible('#testEmailModal'))
    pg.keyboard.press('Escape')
    check('test mail dialog closes with Escape', not pg.is_visible('#testEmailModal'))
    if pg.is_visible('#testEmailModal'):
        pg.locator('#testEmailModal button', has_text='Cancel').click()
    pg.locator('button', has_text='Test Email').click()
    check('recipient filled with the own address', pg.input_value('input[name=test_recipient]') == 'admin@example.com')
    db("UPDATE system_settings SET setting_value='' WHERE setting_key='smtp_host'")
    pg.fill('input[name=test_recipient]', 'someone@example.com')
    with pg.expect_navigation():
        pg.locator('#testEmailModal button[type=submit]').click()
    check('without a mail server: test fails cleanly', 'Test failed' in pg.inner_text('main'), pg.inner_text('main')[:200])
    token = pg.evaluate("document.querySelector('input[name=csrf_token]').value")
    resp = pg.request.post(BASE + '/admin_config.php', form={'action': 'test_email', 'test_recipient': 'nope', 'csrf_token': token})
    check('test mail: invalid address', 'Invalid email address.' in resp.text())

    resp = pg.request.post(BASE + '/admin_config.php', form={'save_config': '1', 'company_company': 'Hacked'})
    check('CSRF refused', resp.status == 403 and setting('company_company') == 'Example GmbH', resp.status)

    pg.set_viewport_size({'width': 420, 'height': 900})
    pg.goto(BASE + '/admin_config.php')
    check('phone: no sideways scrolling', pg.evaluate('document.documentElement.scrollWidth <= window.innerWidth + 1'))

    check('no console errors', not errors, errors[:5])
    check('no requests to other servers', not external, sorted(set(external))[:5])
    br.close()

finish()
