"""Everyday functions behind the pages: create a signature in the generator, list and
switch it off in All Signatures, template editor starts, every admin page shows its
content, CSV preview and import, settings are saved, the test-mail dialog opens."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import *  # noqa: E402,F401,F403
from playwright.sync_api import sync_playwright  # noqa: E402

errors = []      # console errors and page errors
external = []    # requests that left the test server

with sync_playwright() as p:
    br = launch(p)
    pg = br.new_page(viewport={'width': 1400, 'height': 900})
    watch(pg, errors, external)
    pg.on('dialog', lambda d: d.accept())
    install(pg)
    login(pg)

    # Generator: create a signature
    pg.goto(BASE + '/generator.php')
    pg.fill('#inp_name', 'Smoke Tester')
    pg.fill('#inp_role', 'QA')
    pg.fill('#inp_email', 'smoke@example.com')
    pg.fill('#inp_phone', '+49 30 1234567')
    pg.wait_for_timeout(300)
    check('live preview filled', 'Smoke Tester' in pg.inner_text('body'))
    pg.click('button[name=action][value=save]')
    pg.wait_for_load_state()
    n = db("SELECT COUNT(*) FROM user_signatures WHERE email='smoke@example.com'")[0][0]
    check('generator saved', n == 1, n)

    # All Signatures: listed, active switch works
    pg.goto(BASE + '/all_signatures.php')
    check('listed', 'Smoke Tester' in pg.inner_text('main'))
    pg.click('.btn-active-toggle')
    pg.wait_for_timeout(800)
    act = db("SELECT is_active FROM user_signatures WHERE email='smoke@example.com'")[0][0]
    check('switch deactivates', act == 0, act)

    # Template editor: Jodit starts, preview renders
    pg.goto(BASE + '/template_editor.php')
    pg.wait_for_selector('.jodit-wysiwyg', timeout=10000)
    check('Jodit editor loaded', pg.locator('.jodit-wysiwyg').count() >= 1)

    # Template management / images / backup / api / users / logs / gmail / ldap render their main content
    for u, txt in [('admin_templates.php', 'signature_default.html'), ('admin_images.php', 'Media Library'),
                   ('backup_templates.php', 'Backup'), ('admin_api.php', 'Create token'),
                   ('admin_users.php', 'admin'), ('admin_logs.php', 'Security'),
                   ('admin_gmail.php', 'Service-account key'), ('admin_ldap.php', 'Connection'),
                   ('export_signatures.php', 'CSV'), ('about.php', 'SubSignature'), ('profile.php', 'My Profile'),
                   ('change_password.php', 'Password')]:
        pg.goto(BASE + '/' + u)
        check(u + ' content', txt in pg.inner_text('main'), pg.inner_text('main')[:200])

    # CSV import: preview and import
    pg.goto(BASE + '/csv_import.php')
    pg.set_input_files('#csv_file', os.path.join(APP, 'sample_signatures.csv'))
    pg.click('form button.btn-primary[type=submit]:has-text("Preview Import")')
    pg.wait_for_load_state()
    check('csv preview', 'John Doe' in pg.inner_text('main'))
    btn = pg.locator('button:has-text("Confirm & Import")')
    if btn.count():
        btn.first.click()
        pg.wait_for_load_state()
    n = db("SELECT COUNT(*) FROM user_signatures WHERE email IN ('john@example.com', 'jane@example.com')")[0][0]
    check('csv imported', n >= 2, n)
    check('results page has tabs', pg.locator('.section-tabs a[aria-current=page][href="csv_import.php"]').count() == 1
          or 'csv_import.php' in pg.url)

    # Settings: save keeps working
    pg.goto(BASE + '/admin_config.php')
    pg.fill('input[name=company_company]', 'Smoke GmbH')
    pg.click('button:has-text("Save Configuration")')
    pg.wait_for_load_state()
    v = db("SELECT setting_value FROM system_settings WHERE setting_key LIKE 'company%' AND setting_value='Smoke GmbH'")
    check('settings saved', v and v[0][0] == 'Smoke GmbH', v)

    # SMTP test dialog still opens (inline handler on the page)
    pg.click('button:has-text("Test Email")')
    check('test mail dialog', pg.is_visible('#testEmailModal'))

    check('no console errors', not errors, errors[:5])
    check('no requests to other servers', not external, sorted(set(external))[:5])
    br.close()

finish()
