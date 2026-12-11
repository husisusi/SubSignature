"""Generator page: defaults, live preview, optional fields, saving (and a refused
save), the form copy kept in the browser tab, the list with search and pages,
preview dialog, copying, deleting - and that a second user in the same browser
tab never sees the first user's form data."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import *  # noqa: E402,F401,F403
from playwright.sync_api import sync_playwright  # noqa: E402

errors = []
external = []
dialogs = []


def sig_count(where='1=1', *args):
    return db('SELECT COUNT(*) FROM user_signatures WHERE ' + where, *args)[0][0]


def preview_text(pg):
    return pg.inner_text('#live-render-area')


with sync_playwright() as p:
    br = launch(p)
    ctx = br.new_context(viewport={'width': 1400, 'height': 900}, locale='en-US')
    ctx.grant_permissions(['clipboard-read', 'clipboard-write'], origin=BASE)
    pg = ctx.new_page()
    watch(pg, errors, external)
    pg.on('dialog', lambda d: (dialogs.append(d.message), d.accept()))

    install(pg)
    db("UPDATE users SET full_name='Alex Admin' WHERE username='admin'")
    login(pg)
    admin = db("SELECT id FROM users WHERE username='admin'")[0][0]
    pg.evaluate("() => sessionStorage.clear()")

    # ------------------------------------------------------ defaults + preview
    pg.goto(BASE + '/generator.php')
    check('name prefilled from the account', pg.input_value('#inp_name') == 'Alex Admin', pg.input_value('#inp_name'))
    check('email prefilled from the account', pg.input_value('#inp_email') == 'admin@example.com')
    check('default template preselected', pg.input_value('#inp_template') == 'signature_default.html')
    check('preview rendered', 'Alex Admin' in preview_text(pg))
    check('required job title shows sample text', 'Job Title' in preview_text(pg))
    pg.fill('#inp_name', 'Sarah Smith')
    pg.fill('#inp_role', 'Head of Sales')
    check('preview follows typing', 'Sarah Smith' in preview_text(pg) and 'Head of Sales' in preview_text(pg))
    pg.fill('#inp_name', '<img src=x onerror=alert(1)>')
    check('preview: typed markup stays text', pg.locator('#live-render-area img[src=x]').count() == 0
          and '<img src=x' in preview_text(pg))
    pg.fill('#inp_name', 'Sarah Smith')
    pg.select_option('#inp_template', 'signature_pro.html')
    check('template switch updates preview', 'Phone' in preview_text(pg))

    # optional fields
    check('more fields folded', pg.get_attribute('#moreFields', 'open') is None)
    check('hint: template uses the fields', pg.is_visible('#mfPill'))
    pg.click('#moreFields summary')
    pg.fill('#inp_mobile', '+49 170 1234567')
    pg.fill('#inp_custom', 'Sales')
    check('mobile in preview', '+49 170 1234567' in preview_text(pg))
    pg.click('#moreFields summary')
    check('closed bar lists filled fields', '+49 170 1234567' in pg.inner_text('#mfStatus'))
    check('hint hidden once filled', not pg.is_visible('#mfPill'))

    # ------------------------------------------------------------------ save
    pg.fill('#inp_email', 'sarah.smith@example.com')
    pg.fill('#inp_phone', '+49 30 1234567')
    with pg.expect_navigation():
        pg.click('button[name=action][value=save]')
    check('saved', sig_count("email='sarah.smith@example.com' AND mobile='+49 170 1234567' AND custom='Sales' "
                             "AND template='signature_pro.html'") == 1)
    check('success message', 'Signature saved successfully' in pg.inner_text('main'))
    check('listed', 'Sarah Smith' in pg.inner_text('.signature-list'))

    # refused save keeps the form
    pg.fill('#inp_name', 'Bad Phone')
    pg.fill('#inp_phone', 'abc')
    with pg.expect_navigation():
        pg.click('button[name=action][value=save]')
    check('invalid phone refused', 'Invalid phone number format' in pg.inner_text('main'))
    check('form refilled after refusal', pg.input_value('#inp_name') == 'Bad Phone')
    check('nothing saved', sig_count("name='Bad Phone'") == 0)

    # ------------------------------------------------------- form copy in tab
    pg.goto(BASE + '/generator.php')
    pg.fill('#inp_name', 'Kept Name')
    pg.fill('#inp_role', 'Kept Role')
    pg.goto(BASE + '/about.php')
    pg.goto(BASE + '/generator.php')
    check('form copy restored in the same tab', pg.input_value('#inp_role') == 'Kept Role')

    # ------------------------------------------------- list, search, pages
    for i in range(30):
        db("INSERT INTO user_signatures (user_id, name, role, email, phone, template, created_at) VALUES "
           "(?, ?, 'Dev', ?, '+49 30 1', 'signature_default.html', datetime('now', ?))",
           admin, 'Bulk %02d' % i, 'bulk%02d@example.com' % i, '-%d minutes' % (100 - i))
    pg.goto(BASE + '/generator.php')
    check('first page holds 25', pg.locator('.signature-list .signature-item').count() == 25)
    check('page links', pg.locator('.pagination .page-link').count() >= 3)
    with pg.expect_navigation():
        pg.locator('.pagination a.page-link', has_text='2').click()
    check('second page', pg.locator('.signature-list .signature-item').count() == 6 and 'page=2' in pg.url)
    pg.goto(BASE + '/generator.php?page=99')
    check('page number past the end shows the last page', pg.locator('.signature-list .signature-item').count() == 6)
    pg.fill('.search-bar-container input[name=search]', 'Sarah')
    with pg.expect_navigation():
        pg.locator('.search-bar-container button[type=submit]').click()
    check('search', pg.locator('.signature-list .signature-item').count() == 1)
    pg.fill('.search-bar-container input[name=search]', 'nothing-like-this')
    with pg.expect_navigation():
        pg.locator('.search-bar-container button[type=submit]').click()
    check('empty search result message', pg.locator('.empty-state').count() == 1)

    # ------------------------------------------------- preview + copy
    pg.goto(BASE + '/generator.php?search=Sarah')
    item = pg.locator('.signature-list .signature-item').first
    item.locator('button[title="Preview"]').click()
    check('preview dialog', pg.is_visible('#previewModal'))
    check('preview dialog shows signature', 'Sarah Smith' in pg.frame_locator('#modalFrame').locator('body').inner_text())
    pg.click('#modalCloseX')
    check('preview closes (x)', not pg.is_visible('#previewModal'))
    item.locator('button[title="Preview"]').click()
    pg.mouse.click(5, 5)
    check('preview closes (outside)', not pg.is_visible('#previewModal'))
    item.locator('button[title="Copy signature"]').click()
    pg.wait_for_timeout(300)
    clip = pg.evaluate("() => navigator.clipboard.readText()")
    check('copy signature', 'Sarah Smith' in clip, clip[:80])
    pg.evaluate("() => navigator.clipboard.writeText('')")
    pg.click('#btn-copy')
    pg.wait_for_timeout(300)
    clip = pg.evaluate("() => navigator.clipboard.readText()")
    check('copy HTML code', '<' in clip and '>' in clip, clip[:80])
    check('download link', pg.locator('.signature-list a[href^="download.php?id="]').count() == 1)

    # ---------------------------------------------------------------- delete
    sid = db("SELECT id FROM user_signatures WHERE name='Sarah Smith'")[0][0]
    with pg.expect_navigation():
        item.locator('.btn-danger').click()
    check('delete one', sig_count('id=?', sid) == 0)
    other = add_user('second.user', 'user')
    db("INSERT INTO user_signatures (user_id, name, role, email, phone, template) VALUES (?, 'Other Sig', 'x', 'o@example.com', '+49 1 234', 'signature_default.html')", other)
    pg.goto(BASE + '/generator.php')
    with pg.expect_navigation():
        pg.click('.card-header button:has-text("Delete All")')
    check('delete all: own signatures gone', sig_count('user_id=?', admin) == 0)
    # Deleting is limited to the own signatures, also through the old address generate.php.
    token = pg.get_attribute('meta[name=csrf-token]', 'content')
    other_sig = db("SELECT id FROM user_signatures WHERE user_id=?", other)[0][0]
    resp = pg.request.post(BASE + '/generator.php', form={'csrf_token': token, 'action': 'delete', 'id': str(other_sig)})
    check('delete: signature of another user untouched', sig_count('id=?', other_sig) == 1, resp.status)
    resp = pg.request.post(BASE + '/generate.php', form={'action': 'delete', 'id': str(other_sig)})
    check('generate.php: POST without token refused', resp.status == 403 and sig_count('id=?', other_sig) == 1, resp.status)
    db("INSERT INTO user_signatures (user_id, name, role, email, phone, template) VALUES (?, 'Old Address', 'x', 'old@example.com', '+49 1 234', 'signature_default.html')", admin)
    old_sig = db("SELECT id FROM user_signatures WHERE name='Old Address'")[0][0]
    pg.request.post(BASE + '/generate.php', form={'csrf_token': token, 'action': 'delete', 'id': str(old_sig)})
    check('generate.php: delete still works', sig_count('id=?', old_sig) == 0)
    pg.goto(BASE + '/generate.php')
    check('generate.php: GET opens the generator', pg.url.endswith('/generator.php'), pg.url)
    check('delete all: other users untouched', sig_count('user_id=?', other) == 1)
    check('empty list message', pg.locator('.empty-state').count() == 1)

    # ------------------------------------ second user in the same browser tab
    pg.fill('#inp_name', 'Private Admin Name')
    pg.fill('#inp_role', 'Private Role')
    pg.fill('#inp_phone', '+49 89 999999')
    pg.wait_for_timeout(200)
    pg.click('.user-menu-toggle')
    pg.click('#userMenuPanel a.btn-logout')
    pg.wait_for_load_state()
    pg.fill('input[name=username]', 'second.user')
    pg.fill('input[name=password]', USER_PW)
    pg.locator('button[type=submit]').first.click()
    pg.wait_for_load_state()
    pg.goto(BASE + '/generator.php')
    check('second user: no form data of the first user',
          pg.input_value('#inp_role') != 'Private Role' and pg.input_value('#inp_phone') != '+49 89 999999',
          (pg.input_value('#inp_role'), pg.input_value('#inp_phone')))

    # ------------------------------------------------------------ language
    pg.click('.user-menu-toggle')
    with pg.expect_navigation():
        pg.select_option('#userMenuPanel .lang-switch select', 'de')
    db("DELETE FROM user_signatures WHERE user_id=?", other)
    pg.goto(BASE + '/generator.php')
    empty = pg.inner_text('.empty-state')
    check('empty message translated', 'signature' not in empty.lower() or 'Signatur' in empty, empty)
    pg.goto(BASE + '/generator.php?search=xyz')
    empty = pg.inner_text('.empty-state')
    check('no-result message translated', 'No results' not in empty, empty)

    check('no console errors', not errors, errors[:5])
    check('no requests to other servers', not external, sorted(set(external))[:5])
    br.close()

finish()
