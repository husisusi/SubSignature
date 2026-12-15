"""CSV import: upload and preview (delimiters, BOM, optional columns, row errors,
limits, file checks), confirming the import with target user, template and tag,
the result page (a reload never imports twice), cancel and clear, sample file and
format guide - for staff and for a normal user."""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import *  # noqa: E402,F401,F403
from playwright.sync_api import sync_playwright  # noqa: E402

errors = []
external = []
dialogs = []
answer = {'accept': True}
WORK = tempfile.mkdtemp(prefix='subsig-csv-')


def csv_file(name, text, bom=False):
    path = os.path.join(WORK, name)
    with open(path, 'wb') as f:
        if bom:
            f.write(b'\xef\xbb\xbf')
        f.write(text.encode('utf-8'))
    return path


def sig_count(where='1=1', *args):
    return db('SELECT COUNT(*) FROM user_signatures WHERE ' + where, *args)[0][0]


def upload(pg, path):
    pg.goto(BASE + '/csv_import.php')
    pg.set_input_files('#csv_file', path)
    with pg.expect_navigation():
        pg.click('#uploadForm button[type=submit]')


def main_text(pg):
    return pg.inner_text('main')


def stat(pg, kind):
    return pg.inner_text('.stat-' + kind).strip()


def csrf(pg):
    return pg.evaluate("(document.querySelector('meta[name=csrf-token]') || {}).content"
                       " || (document.querySelector('input[name=csrf_token]') || {}).value || ''")


def confirm_import(pg):
    with pg.expect_navigation():
        pg.locator('button:has-text("Confirm & Import")').click()
    pg.wait_for_load_state()


GOOD = ('name,role,email,phone,mobile,custom\n'
        'Ada Example,Engineer,ada@example.com,+49 30 1234567,+49 170 1234567,Research\n'
        '"Bo, Example",Sales,bo@example.com,+49 30 7654321,,\n'
        '\n'
        'Broken Mail,Sales,not-an-address,+49 30 1,,\n'
        'Bad Phone,Sales,bad.phone@example.com,call me,,\n'
        '<img src=x onerror=alert(1)>,Role,xss.csv@example.com,+49 30 9999999,,\n')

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
    login(pg)
    admin = db("SELECT id FROM users WHERE username='admin'")[0][0]
    other = add_user('csv.target', 'user')
    add_user('csv.user', 'user')
    db("UPDATE users SET is_active=0 WHERE username='csv.user'")
    inactive = db("SELECT id FROM users WHERE username='csv.user'")[0][0]

    # ------------------------------------------------------------- the page
    pg.goto(BASE + '/csv_import.php')
    check('tab of the section is current', pg.locator('.section-tabs a[aria-current=page][href="csv_import.php"]').count() == 1)
    check('staff: user select', pg.locator('#user_id').count() == 1)
    check('staff: tag picker', pg.locator('select[name=tag]').count() == 1)
    check('default template preselected', pg.input_value('#template') == 'signature_default.html')
    check('new tag fields hidden', not pg.is_visible('input[name=tag_new]'))
    pg.select_option('select[name=tag]', '__new__')
    check('new tag fields shown', pg.is_visible('input[name=tag_new]'))
    pg.select_option('select[name=tag]', '')
    check('new tag fields hidden again', not pg.is_visible('input[name=tag_new]'))

    # chosen file is shown before uploading
    good = csv_file('good.csv', GOOD)
    pg.set_input_files('#csv_file', good)
    check('chosen file shown', pg.is_visible('#fileInfo') and 'good.csv' in pg.inner_text('#fileNameDisplay'))

    # sample file and format guide
    with pg.expect_download() as dl:
        pg.locator('button:has-text("Download Sample CSV"), a:has-text("Download Sample CSV")').first.click()
    sample = open(dl.value.path(), encoding='utf-8-sig').read()
    check('sample file name', dl.value.suggested_filename == 'sample_import.csv', dl.value.suggested_filename)
    check('sample file columns', sample.splitlines()[0].strip() == 'name,role,email,phone,mobile,custom', sample[:80])
    check('sample uses fictional addresses', '@example.com' in sample and sample.count('\n') >= 2)
    pg.locator('button:has-text("View Format Guide")').click()
    guide = pg.inner_text('.alert-info') if pg.locator('.alert-info').count() else ''
    check('format guide shown', 'name, role, email, phone' in guide and 'mobile, custom' in guide, guide[:120])

    # ------------------------------------------------- preview and row checks
    upload(pg, good)
    check('preview: 3 valid', stat(pg, 'valid').startswith('3'), stat(pg, 'valid'))
    check('preview: 2 errors', stat(pg, 'error').startswith('2'), stat(pg, 'error'))
    check('preview: 5 total (empty line skipped)', stat(pg, 'total').startswith('5'), stat(pg, 'total'))
    rows = pg.locator('.preview-table tbody tr')
    check('preview rows', rows.count() == 5, rows.count())
    check('quoted comma kept', 'Bo, Example' in main_text(pg))
    check('mobile and custom shown', '+49 170 1234567' in main_text(pg) and 'Research' in main_text(pg))
    check('row error: email', 'A valid email address is required.' in main_text(pg))
    check('row error: phone', 'Invalid phone number format.' in main_text(pg))
    check('valid / error rows marked', pg.locator('.preview-table tr.row-valid').count() == 3
          and pg.locator('.preview-table tr.row-error').count() == 2)
    check('markup in a cell stays text', pg.locator('main img[src=x]').count() == 0 and '<img src=x' in main_text(pg))
    check('nothing written by the preview', sig_count("source='csv'") == 0)
    pg.goto(BASE + '/csv_import.php')
    check('preview kept in the session', pg.locator('.preview-table tbody tr').count() == 5)

    # cancel
    pg.locator('.preview-table').scroll_into_view_if_needed()
    with pg.expect_navigation():
        pg.locator('button:has-text("Cancel")').click()
    pg.goto(BASE + '/csv_import.php')
    check('cancel removes the preview', pg.locator('.preview-table').count() == 0)

    # ------------------------------------- import for another user with a tag
    pg.goto(BASE + '/csv_import.php')
    pg.set_input_files('#csv_file', good)
    pg.select_option('#template', 'signature_pro.html')
    pg.select_option('#user_id', str(other))
    pg.select_option('select[name=tag]', '__new__')
    pg.fill('input[name=tag_new]', 'CSV Batch')
    pg.select_option('select[name=tag_color]', 'green')
    with pg.expect_navigation():
        pg.click('#uploadForm button[type=submit]')
    check('preview keeps the chosen user', pg.input_value('#user_id') == str(other))
    check('preview keeps the template', pg.input_value('#template') == 'signature_pro.html')
    check('preview shows the tag', 'CSV Batch' in main_text(pg))
    check('tag not created by the preview', db("SELECT COUNT(*) FROM signature_tags WHERE name='CSV Batch'")[0][0] == 0)
    confirm_import(pg)
    check('result page', 'process_import.php' in pg.url, pg.url)
    check('result: 3 imported', pg.inner_text('.result-card.success .result-number').strip() == '3')
    check('result: 0 failed', pg.inner_text('.result-card.error .result-number').strip() == '0')
    check('result names the user', 'csv.target' in main_text(pg))
    check('result names the template', 'Pro' in main_text(pg))
    check('result names the tag', 'CSV Batch' in main_text(pg))
    check('rows written for the chosen user', sig_count("source='csv' AND user_id=? AND template='signature_pro.html'", other) == 3)
    check('mobile and custom written', sig_count("email='ada@example.com' AND mobile='+49 170 1234567' AND custom='Research'") == 1)
    check('invalid rows not written', sig_count("email='not-an-address' OR email='bad.phone@example.com'") == 0)
    check('markup stored as plain text', sig_count("email='xss.csv@example.com' AND name='<img src=x onerror=alert(1)>'") == 1)
    tag = db("SELECT id, color FROM signature_tags WHERE name='CSV Batch'")
    check('tag created on import', len(tag) == 1 and tag[0][1] == 'green', tag)
    if tag:
        check('tag on every imported row', db("SELECT COUNT(*) FROM signature_tag_map WHERE tag_id=?", tag[0][0])[0][0] == 3)
    before = sig_count()
    pg.reload()
    pg.wait_for_load_state()
    check('reload does not import again', sig_count() == before, (before, sig_count()))
    check('result page tab', pg.locator('.section-tabs a[aria-current=page][href="csv_import.php"]').count() == 1)

    # The import writes what was previewed: a different user in the confirming request is ignored.
    upload(pg, csv_file('pinned.csv', 'name,role,email,phone\nPia Example,Dev,pia@example.com,+49 30 4444444\n'))
    resp = pg.request.post(BASE + '/csv_import.php', form={'csrf_token': csrf(pg), 'action': 'import', 'user_id': str(other)})
    check('import keeps the previewed user', sig_count("email='pia@example.com' AND user_id=?", admin) == 1
          and sig_count("email='pia@example.com' AND user_id=?", other) == 0)

    # semicolon, BOM, quoted values
    semi = csv_file('semi.csv', 'Name;Role;Email;Phone\nCe Example;"Lead; Ops";ce@example.com;+49 30 2222222\n', bom=True)
    upload(pg, semi)
    check('semicolon + BOM + header case', stat(pg, 'valid').startswith('1') and 'Lead; Ops' in main_text(pg), stat(pg, 'valid'))
    confirm_import(pg)
    check('semicolon row written for the admin', sig_count("email='ce@example.com' AND user_id=? AND role='Lead; Ops'", admin) == 1)

    # --------------------------------------------------------- file checks
    upload(pg, csv_file('missing.csv', 'name,role,email\nDe,x,de@example.com\n'))
    check('missing column reported', 'Missing required columns: phone' in main_text(pg), main_text(pg)[:300])
    upload(pg, csv_file('list.txt', GOOD))
    check('other file types refused', 'Invalid file type' in main_text(pg))
    upload(pg, csv_file('empty.csv', ''))
    check('empty file refused', 'Empty or invalid CSV file.' in main_text(pg) or 'Invalid file type' in main_text(pg), main_text(pg)[:200])
    many = 'name,role,email,phone\n' + ''.join('Row %d,Dev,row%d@example.com,+49 30 %07d\n' % (i, i, i) for i in range(2001))
    upload(pg, csv_file('many.csv', many))
    check('row limit', 'Only the first 2000 rows are processed per import.' in main_text(pg) and stat(pg, 'total').startswith('2000'), stat(pg, 'total'))
    pg.goto(BASE + '/csv_import.php')
    big = csv_file('big.csv', 'name,role,email,phone\n' + 'x' * (2 * 1024 * 1024 + 10))
    pg.set_input_files('#csv_file', big)
    check('too large: refused in the browser', 'too large' in (pg.inner_text('.alert-error') if pg.locator('.alert-error').count() else '').lower())
    check('too large: file removed from the form', pg.evaluate("document.getElementById('csv_file').files.length") == 0)
    token = csrf(pg)
    with open(big, 'rb') as f:
        data = f.read()
    resp = pg.request.post(BASE + '/csv_import.php', multipart={
        'csrf_token': token, 'action': 'preview', 'user_id': str(admin), 'template': 'signature_default.html',
        'csv_file': {'name': 'big.csv', 'mimeType': 'text/csv', 'buffer': data}})
    check('too large: refused by the server', 'File too large' in resp.text(), resp.status)

    # ------------------------------------------------------------ security
    resp = pg.request.post(BASE + '/csv_import.php', multipart={
        'action': 'preview', 'user_id': str(admin), 'template': 'signature_default.html',
        'csv_file': {'name': 'good.csv', 'mimeType': 'text/csv', 'buffer': GOOD.encode()}})
    check('CSRF: upload without token refused', resp.status == 403, resp.status)
    resp = pg.request.post(BASE + '/csv_import.php', multipart={
        'csrf_token': token, 'action': 'preview', 'user_id': str(inactive), 'template': 'signature_default.html',
        'csv_file': {'name': 'good.csv', 'mimeType': 'text/csv', 'buffer': GOOD.encode()}})
    check('inactive / unknown target refused', 'does not exist or is not active' in resp.text())
    before = sig_count()
    pg.goto(BASE + '/process_import.php')
    check('results page never imports again', sig_count() == before)

    # ------------------------------------------------------- normal user
    login(pg, 'csv.target', USER_PW)
    pg.goto(BASE + '/process_import.php')
    check('results page without an import goes to the upload', pg.url.rstrip('/').endswith('csv_import.php'), pg.url)
    pg.goto(BASE + '/csv_import.php')
    check('user: no user select', pg.locator('#user_id').count() == 0)
    check('user: no tag picker', pg.locator('select[name=tag]').count() == 0)
    token = csrf(pg)
    resp = pg.request.post(BASE + '/csv_import.php', multipart={
        'csrf_token': token, 'action': 'preview', 'user_id': str(admin), 'template': 'signature_default.html',
        'csv_file': {'name': 'good.csv', 'mimeType': 'text/csv', 'buffer': GOOD.encode()}})
    check('user: import for someone else refused', 'You can only import for yourself' in resp.text())
    # Own-address rule (2.1.1): a user can only import rows with the own address.
    foreign = csv_file('foreign.csv', 'name,role,email,phone\nEd Example,Dev,ed@example.com,+49 30 3333333\n')
    upload(pg, foreign)
    check('user: another address is a row error', 'own account' in pg.inner_text('.preview-table')
          and pg.locator('button:has-text("Confirm & Import")').count() == 0)
    own = csv_file('own.csv', 'name,role,email,phone\nEd Example,Dev,CSV.Target@example.com,+49 30 3333333\n')
    upload(pg, own)
    confirm_import(pg)
    check('user: imports for themselves', sig_count("email='CSV.Target@example.com' AND user_id=?", other) == 1)

    # clear button (asks first)
    upload(pg, own)
    answer['accept'] = False
    pg.locator('button:has-text("Clear")').click()
    pg.wait_for_timeout(300)
    check('clear: cancelled keeps the preview', pg.locator('.preview-table').count() == 1)
    answer['accept'] = True
    with pg.expect_navigation():
        pg.locator('button:has-text("Clear")').click()
    pg.goto(BASE + '/csv_import.php')
    check('clear: preview removed', pg.locator('.preview-table').count() == 0)

    check('no console errors', not errors, errors[:5])
    check('no requests to other servers', not external, sorted(set(external))[:5])
    br.close()

finish()
