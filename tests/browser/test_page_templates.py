"""Templates overview, preview and backup: the list (default first, usage), set as
default, rename (signatures and LDAP setting follow), delete (never the default),
importing HTML files (active content removed, PHP refused, never overwritten), the
preview page (sandboxed), the raw source for the editor, the ZIP backup - and that
only administrators and technicians get there."""
import io
import os
import sys
import tempfile
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import *  # noqa: E402,F401,F403
from playwright.sync_api import sync_playwright  # noqa: E402

errors = []
external = []
dialogs = []
answer = {'accept': True}
TPL = os.path.join(APP, 'templates')
WORK = tempfile.mkdtemp(prefix='subsig-tpl-')


def tpl_file(name):
    return os.path.join(TPL, name)


def write(name, text):
    path = os.path.join(WORK, name)
    with open(path, 'w', encoding='utf-8') as f:
        f.write(text)
    return path


def row_of(pg, filename):
    return pg.locator('tbody tr', has=pg.locator('code', has_text=filename)).first


def csrf(pg):
    return pg.evaluate("(document.querySelector('meta[name=csrf-token]') || {}).content"
                       " || (document.querySelector('input[name=csrf_token]') || {}).value || ''")


def flash(pg):
    return pg.inner_text('main')


with sync_playwright() as p:
    br = launch(p)
    ctx = br.new_context(viewport={'width': 1400, 'height': 900}, locale='en-US', accept_downloads=True)
    pg = ctx.new_page()
    watch(pg, errors, external)

    def on_dialog(d):
        dialogs.append(d.message)
        d.accept() if answer['accept'] else d.dismiss()
    pg.on('dialog', on_dialog)

    install(pg)
    admin = db("SELECT id FROM users WHERE username='admin'")[0][0]
    add_user('tpl.user', 'user')
    add_user('tpl.tech', 'technician')
    for i in range(3):
        db("INSERT INTO user_signatures (user_id, name, role, email, phone, template) VALUES (?, ?, 'Dev', ?, '+49 30 1', 'signature_pro.html')",
           admin, 'Pro %d' % i, 'pro%d@example.com' % i)
    db("INSERT INTO user_signatures (user_id, name, role, email, phone, template) VALUES (?, 'Compact 0', 'Dev', 'c0@example.com', '+49 30 1', 'signature_compact.html')", admin)
    db("INSERT INTO system_settings (setting_key, setting_value) VALUES ('ldap_template', 'signature_compact.html')")

    # -------------------------------------------------------------- access
    login(pg, 'tpl.user', USER_PW)
    for u in ('admin_templates.php', 'template_editor.php', 'backup_templates.php'):
        pg.goto(BASE + '/' + u)
        check('user: %s refused' % u, u not in pg.url, pg.url)
    resp = pg.request.get(BASE + '/load_template.php?file=signature_pro.html', max_redirects=0)
    check('user: template source refused', resp.status != 200, resp.status)
    login(pg, 'tpl.tech', USER_PW)
    pg.goto(BASE + '/admin_templates.php')
    check('technician: overview opens', 'admin_templates.php' in pg.url)
    login(pg)

    # ------------------------------------------------------------ overview
    pg.goto(BASE + '/admin_templates.php')
    check('tab of the section is current', pg.locator('.section-tabs a[aria-current=page][href="admin_templates.php"]').count() == 1)
    rows = [r.locator('code').inner_text() for r in pg.locator('tbody tr', has=pg.locator('code')).all()]
    check('five templates listed', len(rows) == 5, rows)
    check('default first, then by usage', rows[:3] == ['signature_default.html', 'signature_pro.html', 'signature_compact.html'], rows)
    check('totals', '5' in pg.inner_text('main') and 'Total Usage' in pg.inner_text('main'))
    check('usage shown', '3 signatures' in row_of(pg, 'signature_pro.html').inner_text())
    check('unused shown', 'Unused' in row_of(pg, 'signature_minimal.html').inner_text())
    d = row_of(pg, 'signature_default.html')
    check('default marked', 'Default' in d.inner_text() and d.locator('.btn-star.active').count() == 1)
    check('default cannot be deleted', d.locator('button.btn-danger').count() == 0 and d.locator('button[disabled]').count() == 1)
    check('preview link opens in a new tab', row_of(pg, 'signature_pro.html').locator('a[href^="preview_template.php"][target=_blank]').count() == 1)

    # set as default
    with pg.expect_navigation():
        row_of(pg, 'signature_modern.html').locator('.btn-star').click()
    check('default changed', 'Default template updated to: Modern' in flash(pg))
    check('default stored', open(tpl_file('default_config.txt')).read().strip() == 'signature_modern.html')
    rows = [r.locator('code').inner_text() for r in pg.locator('tbody tr', has=pg.locator('code')).all()]
    check('new default first', rows[0] == 'signature_modern.html', rows)
    resp = pg.request.post(BASE + '/admin_templates.php', form={'csrf_token': csrf(pg), 'set_default': '1', 'template_name': '../config.php'})
    check('default: only existing templates', open(tpl_file('default_config.txt')).read().strip() == 'signature_modern.html')

    # rename
    r = row_of(pg, 'signature_compact.html')
    r.locator('button[title=Rename]').click()
    form = pg.locator('tr.rename-row', has=pg.locator('input[name=old_name][value="signature_compact.html"]'))
    check('rename row opens', form.is_visible())
    form.locator('button:has-text("Cancel")').click()
    check('rename row closes', not form.is_visible())
    r.locator('button[title=Rename]').click()
    form.locator('input[name=new_name]').fill('bad name.html')
    with pg.expect_navigation():
        form.locator('button[type=submit]').click()
    check('rename: format checked', 'Format must be: signature_name.html' in flash(pg))
    row_of(pg, 'signature_compact.html').locator('button[title=Rename]').click()
    form.locator('input[name=new_name]').fill('signature_pro.html')
    with pg.expect_navigation():
        form.locator('button[type=submit]').click()
    check('rename: existing name refused', 'Name already exists!' in flash(pg))
    row_of(pg, 'signature_compact.html').locator('button[title=Rename]').click()
    form.locator('input[name=new_name]').fill('signature_compact_two.html')
    with pg.expect_navigation():
        form.locator('button[type=submit]').click()
    check('renamed', 'Template renamed successfully.' in flash(pg) and os.path.exists(tpl_file('signature_compact_two.html'))
          and not os.path.exists(tpl_file('signature_compact.html')))
    check('signatures follow the new name', db("SELECT COUNT(*) FROM user_signatures WHERE template='signature_compact_two.html'")[0][0] == 1)
    check('LDAP setting follows', db("SELECT setting_value FROM system_settings WHERE setting_key='ldap_template'")[0][0] == 'signature_compact_two.html')
    row_of(pg, 'signature_modern.html').locator('button[title=Rename]').click()
    pg.locator('tr.rename-row', has=pg.locator('input[name=old_name][value="signature_modern.html"]')).locator('input[name=new_name]').fill('signature_modern_x.html')
    with pg.expect_navigation():
        pg.locator('tr.rename-row', has=pg.locator('input[name=old_name][value="signature_modern.html"]')).locator('button[type=submit]').click()
    check('renaming the default keeps it the default', open(tpl_file('default_config.txt')).read().strip() == 'signature_modern_x.html')

    # delete
    answer['accept'] = False
    row_of(pg, 'signature_minimal.html').locator('button.btn-danger').click()
    pg.wait_for_timeout(300)
    check('delete asks first', os.path.exists(tpl_file('signature_minimal.html')) and dialogs and 'Really delete?' in dialogs[-1])
    answer['accept'] = True
    row_of(pg, 'signature_pro.html').locator('button.btn-danger').click()
    pg.wait_for_load_state()
    check('delete names the signatures that use it', '3 signatures use this template' in dialogs[-1], dialogs[-1:])
    check('deleted', not os.path.exists(tpl_file('signature_pro.html')) and 'Template deleted successfully.' in flash(pg))
    resp = pg.request.post(BASE + '/admin_templates.php', form={'csrf_token': csrf(pg), 'action': 'delete_template', 'template': 'signature_modern_x.html'})
    check('the default is never deleted', os.path.exists(tpl_file('signature_modern_x.html')) and 'Cannot delete the active default template' in resp.text())
    resp = pg.request.post(BASE + '/admin_templates.php', form={'csrf_token': csrf(pg), 'action': 'delete_template', 'template': '../index.php'})
    check('delete: paths refused', os.path.exists(os.path.join(APP, 'index.php')) and 'Template not found!' in resp.text())
    resp = pg.request.post(BASE + '/admin_templates.php', form={'action': 'delete_template', 'template': 'signature_minimal.html'})
    check('CSRF: refused without token', resp.status == 403 and os.path.exists(tpl_file('signature_minimal.html')), resp.status)

    # import
    pg.goto(BASE + '/admin_templates.php')
    pg.locator('button:has-text("Import HTML")').click()
    check('import dialog opens', pg.is_visible('#importModal'))
    pg.locator('#importModal button:has-text("Cancel")').click()
    check('import dialog closes', not pg.is_visible('#importModal'))
    pg.locator('button:has-text("Import HTML")').click()
    pg.mouse.click(10, 450)
    check('click outside closes the dialog', not pg.is_visible('#importModal'))
    pg.locator('button:has-text("Import HTML")').click()
    good = write('Brand New.html', '<div><b>{{NAME}}</b><script>alert(1)</script><img src=x onerror="alert(2)"></div>')
    php = write('evil.html', '<div><?php echo 1; ?></div>')
    txt = write('notes.txt', 'hello')
    pg.set_input_files('#importModal input[type=file]', [good, php, txt])
    check('chosen files counted', '3' in pg.inner_text('#uploadText') and 'file(s) selected' in pg.inner_text('#uploadText'))
    with pg.expect_navigation():
        pg.locator('#importModal button[type=submit]').click()
    text = flash(pg)
    check('import: one imported', 'Successfully imported 1 template(s).' in text, text[:300])
    check('import: PHP refused', 'evil.html: Contains PHP/XML processing instructions' in text)
    check('import: other types refused', 'notes.txt: Only .html files allowed.' in text)
    imported = tpl_file('signature_brand_new.html') if os.path.exists(tpl_file('signature_brand_new.html')) else tpl_file('signature_brandnew.html')
    check('import: stored as signature_*.html', os.path.exists(imported), sorted(os.listdir(TPL)))
    content = open(imported).read() if os.path.exists(imported) else ''
    check('import: active content removed', '<script' not in content and 'onerror' not in content and '{{NAME}}' in content, content)
    pg.locator('button:has-text("Import HTML")').click()
    pg.set_input_files('#importModal input[type=file]', [good])
    with pg.expect_navigation():
        pg.locator('#importModal button[type=submit]').click()
    check('import: never overwrites', len([f for f in os.listdir(TPL) if f.startswith(os.path.basename(imported)[:-5])]) == 2, sorted(os.listdir(TPL)))

    # ------------------------------------------------------------- preview
    resp = pg.request.get(BASE + '/preview_template.php?template=signature_default.html')
    csp = resp.headers.get('content-security-policy', '')
    check('preview: sandboxed', resp.status == 200 and 'sandbox' in csp and "default-src 'none'" in csp, csp)
    check('preview: sample data', 'John Doe' in resp.text() and '{{NAME}}' not in resp.text())
    check('preview: fictional sample address', '@company.com' not in resp.text() and 'john.doe@example.com' in resp.text())
    resp = pg.request.get(BASE + '/preview_template.php?template=../../index.php')
    check('preview: paths refused', resp.status == 404)

    # ------------------------------------------------------ source loading
    resp = pg.request.get(BASE + '/load_template.php?file=signature_default.html')
    check('source: plain text', resp.status == 200 and resp.headers.get('content-type', '').startswith('text/plain') and '{{NAME}}' in resp.text())
    check('source: nosniff', resp.headers.get('x-content-type-options') == 'nosniff')
    resp = pg.request.get(BASE + '/load_template.php?file=../includes/config.php')
    check('source: paths refused', resp.status == 404)
    resp = pg.request.get(BASE + '/load_template.php?file=email_notification.html')
    check('source: mail wrapper editable', resp.status == 200)

    # -------------------------------------------------------------- backup
    pg.goto(BASE + '/backup_templates.php')
    check('backup tab current', pg.locator('.section-tabs a[aria-current=page][href="backup_templates.php"]').count() == 1)
    n_tpl = len([f for f in os.listdir(TPL) if f.startswith('signature_') and f.endswith('.html')])
    check('backup: count shown', '%d Templates found' % n_tpl in pg.inner_text('main'), pg.inner_text('main')[:300])
    pg.locator('button:has-text("Create Backup")').click()
    pg.wait_for_timeout(400)
    check('backup: dialog opens', pg.is_visible('#backupModal'))
    pg.locator('#backupModal button:has-text("Cancel")').click()
    pg.wait_for_timeout(400)
    check('backup: dialog closes', not pg.is_visible('#backupModal'))
    pg.locator('button:has-text("Create Backup")').click()
    pg.wait_for_timeout(400)
    with pg.expect_download() as dl:
        pg.locator('#backupModal button[type=submit]').click()
    z = zipfile.ZipFile(dl.value.path())
    names = sorted(z.namelist())
    check('backup: file name', dl.value.suggested_filename.startswith('subsignature_backup_') and dl.value.suggested_filename.endswith('.zip'))
    check('backup: all templates', len([n for n in names if n.startswith('signature_')]) == n_tpl, names)
    check('backup: mail wrapper and default marker', 'email_notification.html' in names and 'default_config.txt' in names, names)
    check('backup: nothing else', all(n.endswith('.html') or n == 'default_config.txt' for n in names) and not any('/' in n for n in names), names)
    resp = pg.request.post(BASE + '/backup_templates.php', form={})
    check('backup: CSRF refused', resp.status == 403, resp.status)

    check('no console errors', not errors, errors[:5])
    check('no requests to other servers', not external, sorted(set(external))[:5])
    br.close()

finish()
