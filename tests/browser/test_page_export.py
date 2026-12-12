"""Export page: own data for every user, other users' data for staff only, the
CSV file (columns, UTF-8 BOM, protection against spreadsheet formulas, active
flag), the ZIP archive, the short preview and the empty state."""
import csv
import io
import os
import sys
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import *  # noqa: E402,F401,F403
from playwright.sync_api import sync_playwright  # noqa: E402

errors = []
external = []
HEADER = ['Name', 'Role', 'Email', 'Phone', 'Template', 'Created Date', 'Mobile', 'Custom', 'Active']


def seed(user_id, n, prefix):
    for i in range(n):
        db("INSERT INTO user_signatures (user_id, name, role, email, phone, mobile, custom, template, created_at, is_active) "
           "VALUES (?, ?, 'Engineer', ?, '+49 30 1234567', '', '', 'signature_default.html', datetime('now', ?), 1)",
           user_id, '%s %02d' % (prefix, i), '%s%02d@example.com' % (prefix.lower(), i), '-%d minutes' % (100 - i))


def download(pg, selector):
    with pg.expect_download() as dl:
        pg.locator(selector).first.click()
    return dl.value


def read_csv(dl):
    raw = open(dl.path(), 'rb').read()
    return raw, list(csv.reader(io.StringIO(raw.decode('utf-8-sig'))))


with sync_playwright() as p:
    br = launch(p)
    ctx = br.new_context(viewport={'width': 1400, 'height': 900}, locale='en-US', accept_downloads=True)
    pg = ctx.new_page()
    watch(pg, errors, external)
    install(pg)
    admin = db("SELECT id FROM users WHERE username='admin'")[0][0]
    db("UPDATE users SET full_name='Alex Admin' WHERE id=?", admin)
    user = add_user('export.user', 'user')
    db("UPDATE users SET full_name='' WHERE id=?", user)  # created without a full name
    empty = add_user('export.empty', 'user')
    seed(user, 7, 'Uma')
    db("INSERT INTO user_signatures (user_id, name, role, email, phone, mobile, custom, template, is_active) VALUES "
       "(?, '=HYPERLINK(\"http://example.com\")', '@SUM(1)', 'formula@example.com', '+49 30 1', '+49 170 1', '-1+1', 'signature_pro.html', 0)", user)
    seed(admin, 2, 'Abe')

    # -------------------------------------------------------- normal user
    login(pg, 'export.user', USER_PW)
    pg.goto(BASE + '/export_signatures.php')
    check('tab of the section is current', pg.locator('.section-tabs a[aria-current=page][href="export_signatures.php"]').count() == 1)
    check('own name shown (user name when there is no full name)', pg.inner_text('.user-header-card h3').strip() == 'export.user',
          pg.inner_text('.user-header-card h3'))
    check('own count', '8' in pg.inner_text('.signature-count-badge'), pg.inner_text('.signature-count-badge'))
    check('no user select for users', pg.locator('#view_user').count() == 0)
    check('preview shows 5 rows', pg.locator('.preview-table tbody tr').count() == 5)
    check('preview mentions the rest', '3 more' in pg.inner_text('main'))
    check('preview newest first', 'HYPERLINK' in pg.locator('.preview-table tbody tr').first.inner_text())

    dl = download(pg, 'a[href*="export=1"]')
    check('CSV file name names the user', dl.suggested_filename.startswith('signatures_export_user_'), dl.suggested_filename)
    raw, rows = read_csv(dl)
    check('CSV starts with a UTF-8 BOM', raw.startswith(b'\xef\xbb\xbf'))
    check('CSV columns', rows and rows[0] == HEADER, rows[:1])
    check('CSV has all own rows', len(rows) == 9, len(rows))
    data = {r[2]: r for r in rows[1:]}
    f = data.get('formula@example.com', [''] * 9)
    check('formula in name neutralised', f[0].startswith("'="), f[0])
    check('formula in role neutralised', f[1] == "'@SUM(1)", f[1])
    check('formula in custom neutralised', f[7] == "'-1+1", f[7])
    check('phone numbers stay as they are', f[3] == '+49 30 1' and f[6] == '+49 170 1', (f[3], f[6]))
    check('inactive flag', f[8] == 'no' and data.get('uma00@example.com', [''] * 9)[8] == 'yes')
    check('no other users in the CSV', 'abe00@example.com' not in data)

    # A user cannot export someone else - the parameter is ignored.
    pg.goto(BASE + '/export_signatures.php?view_user=%d' % admin)
    check('user: view of another user ignored', 'export.user' in pg.inner_text('.user-header-card'))
    resp = pg.request.get(BASE + '/export_signatures.php?export=1&user_id=%d' % admin)
    body = resp.body().decode('utf-8-sig', 'replace')
    check('user: export of another user gives the own data', 'abe00@example.com' not in body and 'uma00@example.com' in body)
    resp = pg.request.get(BASE + '/download_all.php?user_id=%d' % admin)
    z = zipfile.ZipFile(io.BytesIO(resp.body()))
    check('user: ZIP of another user gives the own data', any('uma' in n for n in z.namelist()) and not any('abe' in n for n in z.namelist()), z.namelist()[:3])

    dl = download(pg, 'a[href^="download_all.php"]')
    z = zipfile.ZipFile(dl.path())
    names = z.namelist()
    check('ZIP: one HTML file per signature', len([n for n in names if n.startswith('signatures/') and n.endswith('.html')]) == 8, names[:4])
    check('ZIP: readme and manifest', 'README.txt' in names and 'manifest.json' in names)
    html = z.read([n for n in names if 'uma_00' in n][0]).decode('utf-8')
    check('ZIP: rendered signature', 'Uma 00' in html and '{{' not in html)

    login(pg, 'export.empty', USER_PW)
    pg.goto(BASE + '/export_signatures.php')
    check('empty state', 'No signatures found' in pg.inner_text('main'))
    check('empty state: no download buttons', pg.locator('a[href*="export=1"]').count() == 0)
    check('empty state: link to the generator', pg.locator('main a[href="generator.php"]').count() == 1)

    # -------------------------------------------------------------- staff
    login(pg)
    pg.goto(BASE + '/export_signatures.php')
    check('admin: own data first', 'Alex Admin' in pg.inner_text('.user-header-card'))
    check('admin: no warning for own data', pg.locator('main .alert-warning').count() == 0)
    with pg.expect_navigation():
        pg.select_option('#view_user', str(user))
    check('admin: other user loaded', 'export.user' in pg.inner_text('.user-header-card'))
    check('admin: warning for another user', pg.locator('main .alert-warning').count() == 1)
    raw, rows = read_csv(download(pg, 'a[href*="export=1"]'))
    check('admin: CSV of the chosen user', len(rows) == 9 and any(r[2] == 'uma00@example.com' for r in rows[1:]))
    dl = download(pg, 'a[href^="download_all.php"]')
    check('admin: ZIP of the chosen user', 'export_user' in dl.suggested_filename, dl.suggested_filename)
    with pg.expect_navigation():
        pg.locator('a:has-text("View My Data")').click()
    check('admin: back to own data', 'Alex Admin' in pg.inner_text('.user-header-card'))
    pg.goto(BASE + '/export_signatures.php?view_user=%d' % empty)
    check('admin: empty user', 'No signatures found' in pg.inner_text('main'))
    check('admin: no generator link for someone else', pg.locator('main a[href="generator.php"]').count() == 0)

    pg.goto(BASE + '/export_signatures.php?view_user=999999')
    check('admin: unknown user reported', 'User not found.' in pg.inner_text('main') and 'Alex Admin' in pg.inner_text('.user-header-card'))
    resp = pg.request.post(BASE + '/export_signatures.php', form={'export_type': 'selected', 'user_id': str(user)})
    check('export only answers GET', 'text/csv' not in resp.headers.get('content-type', ''), resp.headers.get('content-type'))

    check('no console errors', not errors, errors[:5])
    check('no requests to other servers', not external, sorted(set(external))[:5])
    br.close()

finish()
