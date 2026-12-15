"""All Signatures page: list and infinite scroll, filters, selection and bulk
actions, tags, activate / deactivate, edit dialog, sync details, the signature
viewer, sending by mail, deleting - for staff and for a normal user."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import *  # noqa: E402,F401,F403
from playwright.sync_api import sync_playwright  # noqa: E402

errors = []
external = []
dialogs = []
answer = {'accept': True}


def sig_count(where='1=1', *args):
    return db('SELECT COUNT(*) FROM user_signatures WHERE ' + where, *args)[0][0]


_age = [1000]


def seed(user_id, n, prefix, source=None, template='signature_default.html'):
    # Every row gets its own creation time, so "newest first" is unambiguous.
    for i in range(n):
        _age[0] -= 1
        db("INSERT INTO user_signatures (user_id, name, role, email, phone, template, source, created_at) "
           "VALUES (?, ?, 'Engineer', ?, '+49 30 1234567', ?, ?, datetime('now', ?))",
           user_id, '%s %02d' % (prefix, i), '%s%02d@example.com' % (prefix.lower(), i), template, source,
           '-%d minutes' % _age[0])


def items(pg):
    return pg.locator('#signatureListContainer .signature-item').count()


def go(pg, query=''):
    pg.goto(BASE + '/all_signatures.php' + query)
    pg.wait_for_load_state('load')


def check_item(pg, name, on=True):
    box = pg.locator('.signature-item', has=pg.locator('h4', has_text=name)).first.locator('.sig-checkbox')
    box.set_checked(on)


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
    login(pg)
    admin = db("SELECT id FROM users WHERE username='admin'")[0][0]
    other = add_user('other.user', 'user')
    seed(admin, 18, 'Alpha')
    seed(other, 6, 'Beta', source='csv')
    seed(admin, 1, 'Gamma', source='ldap', template='signature_pro.html')
    total = sig_count()
    gamma = db("SELECT id FROM user_signatures WHERE name='Gamma 00'")[0][0]
    alpha0 = db("SELECT id FROM user_signatures WHERE name='Alpha 00'")[0][0]
    db("INSERT INTO signature_device_status (signature_id, device_id, status, message, agent_version, synced_at) "
       "VALUES (?, 'PC-TEST-01', 'ok', '', '1.0.0', datetime('now'))", gamma)
    db("INSERT INTO signature_device_status (signature_id, device_id, status, message, agent_version, synced_at) "
       "VALUES (?, 'PC-TEST-02', 'error', 'Outlook profile not found', '1.0.0', datetime('now'))", alpha0)

    # ---------------------------------------------------------------- list
    go(pg)
    check('count badge shows all', pg.inner_text('.card-header .count-badge').strip() == str(total), pg.inner_text('.card-header .count-badge'))
    check('first page has 10 rows', items(pg) == 10, items(pg))
    for _ in range(6):
        pg.mouse.wheel(0, 20000)
        pg.wait_for_timeout(500)
    check('infinite scroll loads all', items(pg) == total, items(pg))
    check('end of list shown', pg.is_visible('#endOfResults'))
    check('newest first', pg.locator('.signature-item h4').first.inner_text().startswith('Gamma'))
    check('owner badge for all users', pg.locator('.signature-item', has=pg.locator('h4', has_text='Beta 00')).first.inner_text().find('other.user') >= 0)

    # ------------------------------------------------------------- filters
    go(pg)
    pg.fill('.filter-bar input[name=search]', 'Beta')
    pg.locator('.filter-bar button[type=submit]').click()
    pg.wait_for_load_state()
    check('search', pg.inner_text('.card-header .count-badge').strip() == '6')
    check('search keeps text', pg.input_value('.filter-bar input[name=search]') == 'Beta')
    with pg.expect_navigation():
        pg.select_option('.filter-bar select[name=source]', 'csv')
    check('source filter submits by itself', 'source=csv' in pg.url, pg.url)
    with pg.expect_navigation():
        pg.select_option('.filter-bar select[name=sort]', 'name')
    names = pg.eval_on_selector_all('.signature-item h4', 'els => els.map(e => e.textContent.trim())')
    check('sort by name', names == sorted(names), names)
    pg.click('a:has-text("Reset filters")')
    pg.wait_for_load_state()
    check('reset filters', pg.inner_text('.card-header .count-badge').strip() == str(total))
    with pg.expect_navigation():
        pg.select_option('.filter-bar select[name=user_id]', str(other))
    check('user filter', pg.inner_text('.card-header .count-badge').strip() == '6')
    with pg.expect_navigation():
        pg.select_option('.filter-bar select[name=template]', 'signature_default.html')
    check('template filter keeps user', pg.inner_text('.card-header .count-badge').strip() == '6' and 'user_id=%d' % other in pg.url)

    # ------------------------------------------------- selection + bulk bar
    # Sorted by name, Alpha 00 - Alpha 09 are on the first page.
    go(pg, '?sort=name')
    check('bulk bar hidden', not pg.is_visible('#bulkBar'))
    check('send button disabled', 'btn-disabled' in (pg.get_attribute('#btnSendSelected', 'class') or ''))
    check_item(pg, 'Alpha 01')
    check_item(pg, 'Alpha 02')
    check('bulk bar shown', pg.is_visible('#bulkBar'))
    check('bulk count', '2' in pg.inner_text('#bulkCount'))
    check('delete selected shows count', '(2)' in pg.inner_text('#btnDeleteSelected'))
    check('send selected shows count', '(2)' in pg.inner_text('#btnSendSelected'))
    pg.set_checked('#selectAll', True)
    checked = pg.eval_on_selector_all('#signatureListContainer .sig-checkbox', 'els => els.filter(e => e.checked).length')
    check('select all visible', checked == items(pg), (checked, items(pg)))
    pg.set_checked('#selectAll', False)
    check('unselect all hides bar', not pg.is_visible('#bulkBar'))

    # bulk template
    check_item(pg, 'Alpha 01')
    check_item(pg, 'Alpha 02')
    pg.select_option('#bulkTemplate', 'signature_minimal.html')
    dialogs.clear()
    with pg.expect_navigation():
        pg.click('#bulkBar [data-bulk=bulk_template]')
    check('bulk template asked first', dialogs and '(2)' in dialogs[-1], dialogs)
    n = sig_count("name IN ('Alpha 01','Alpha 02') AND template='signature_minimal.html'")
    check('bulk template changed 2', n == 2, n)
    check('success message', 'Template changed for 2 signatures' in pg.inner_text('main'))

    # bulk deactivate / activate
    check_item(pg, 'Alpha 03')
    check_item(pg, 'Alpha 04')
    with pg.expect_navigation():
        pg.click('#bulkBar [data-bulk=bulk_active][data-active="0"]')
    check('bulk deactivate', sig_count("name IN ('Alpha 03','Alpha 04') AND is_active=0") == 2)
    check('inactive badge shown', pg.locator('.signature-item', has=pg.locator('h4', has_text='Alpha 03')).locator('.inactive-badge').count() == 1)
    with pg.expect_navigation():
        pg.select_option('.filter-bar select[name=status]', 'inactive')
    check('status filter inactive', pg.inner_text('.card-header .count-badge').strip() == '2')
    pg.set_checked('#selectAll', True)
    with pg.expect_navigation():
        pg.click('#bulkBar [data-bulk=bulk_active][data-active="1"]')
    check('bulk activate', sig_count('is_active=0') == 0)
    go(pg, '?sort=name')

    # single toggle
    row = pg.locator('.signature-item', has=pg.locator('h4', has_text='Alpha 05')).first
    with pg.expect_navigation():
        row.locator('.btn-active-toggle').click()
    check('row deactivated', sig_count("name='Alpha 05' AND is_active=0") == 1)
    row = pg.locator('.signature-item', has=pg.locator('h4', has_text='Alpha 05')).first
    check('switch shows off', 'is-off' in (row.locator('.btn-active-toggle').get_attribute('class') or ''))
    with pg.expect_navigation():
        row.locator('.btn-active-toggle').click()
    check('row activated', sig_count("name='Alpha 05' AND is_active=1") == 1)

    # ---------------------------------------------------------------- tags
    pg.click('.tag-manager summary')
    pg.fill('.tag-create input[name=name]', 'Sales Team')
    pg.select_option('.tag-create select[name=color]', 'green')
    with pg.expect_navigation():
        pg.click('.tag-create button[type=submit]')
    tag = db("SELECT id FROM signature_tags WHERE name='Sales Team'")
    check('tag created', len(tag) == 1)
    tag_id = tag[0][0] if tag else 0
    check_item(pg, 'Alpha 06')
    check_item(pg, 'Alpha 07')
    pg.select_option('#bulkTag', str(tag_id))
    with pg.expect_navigation():
        pg.click('#bulkBar [data-bulk=bulk_tag][data-mode=add]')
    check('tag added to 2', db('SELECT COUNT(*) FROM signature_tag_map WHERE tag_id=?', tag_id)[0][0] == 2)
    check('tag shown on row', pg.locator('.signature-item', has=pg.locator('h4', has_text='Alpha 06')).locator('.sig-tag').count() == 1)
    with pg.expect_navigation():
        pg.locator('.signature-item', has=pg.locator('h4', has_text='Alpha 06')).locator('.sig-tag').first.click()
    check('click on tag filters', pg.inner_text('.card-header .count-badge').strip() == '2' and 'tag=%d' % tag_id in pg.url)
    check_item(pg, 'Alpha 07')
    pg.select_option('#bulkTag', str(tag_id))
    with pg.expect_navigation():
        pg.click('#bulkBar [data-bulk=bulk_tag][data-mode=remove]')
    check('tag removed from 1', db('SELECT COUNT(*) FROM signature_tag_map WHERE tag_id=?', tag_id)[0][0] == 1)
    go(pg, '?sort=name')
    pg.click('.tag-manager summary')
    with pg.expect_navigation():
        pg.click('.tag-manager .tag-del')
    check('tag deleted', db('SELECT COUNT(*) FROM signature_tags')[0][0] == 0)

    # --------------------------------------------------------- edit dialog
    go(pg, '?search=Gamma')
    pg.locator('.signature-item').first.locator('button[title="Edit"]').click()
    check('edit dialog opens', pg.is_visible('#editModal'))
    check('edit: name filled', pg.input_value('#edit_name') == 'Gamma 00')
    check('edit: template filled', pg.input_value('#edit_template') == 'signature_pro.html')
    check('edit: LDAP warning', pg.is_visible('#editLdapWarning'))
    pg.locator('#editModal .modal-footer button[type=button]').click()
    check('edit: cancel closes', not pg.is_visible('#editModal'))
    pg.locator('.signature-item').first.locator('button[title="Edit"]').click()
    pg.fill('#edit_role', 'Chief Engineer')
    pg.fill('#edit_mobile', '+49 170 7654321')
    with pg.expect_navigation():
        pg.click('#editModal button[type=submit]')
    row = db("SELECT role, mobile FROM user_signatures WHERE id=?", gamma)[0]
    check('edit saved', row == ('Chief Engineer', '+49 170 7654321'), row)
    check('edit keeps the filter', 'search=Gamma' in pg.url)
    pg.locator('.signature-item').first.locator('button[title="Edit"]').click()
    pg.fill('#edit_phone', 'not a phone')
    with pg.expect_navigation():
        pg.click('#editModal button[type=submit]')
    check('edit: invalid phone refused', 'Invalid phone number format' in pg.inner_text('main'))
    check('edit: nothing changed', db("SELECT phone FROM user_signatures WHERE id=?", gamma)[0][0] == '+49 30 1234567')

    # --------------------------------------------------------- sync details
    pg.locator('.signature-item').first.locator('.sync-badge').click()
    check('sync dialog opens', pg.is_visible('#syncModal'))
    check('sync dialog name', pg.inner_text('#syncModalName') == 'Gamma 00')
    check('sync dialog device', 'PC-TEST-01' in pg.inner_text('#syncModalTable'))
    pg.mouse.click(5, 5)
    check('click outside closes sync dialog', not pg.is_visible('#syncModal'))
    go(pg, '?search=Alpha+00')
    pg.locator('.signature-item').first.locator('.sync-badge').click()
    check('sync dialog error message', 'Outlook profile not found' in pg.inner_text('#syncModalTable'))
    pg.keyboard.press('Escape')
    pg.locator('#syncModal .close-modal-btn').click() if pg.is_visible('#syncModal') else None
    check('sync dialog closes', not pg.is_visible('#syncModal'))

    # ---------------------------------------------------------------- viewer
    go(pg, '?sort=name')
    pg.click('#btnShowAll')
    pg.wait_for_selector('#sigViewer', state='visible')
    pg.wait_for_function("() => document.getElementById('svCounter').textContent.trim() !== ''")
    check('viewer counter', pg.inner_text('#svCounter').strip() == '1 of %d' % total, pg.inner_text('#svCounter'))
    first = pg.inner_text('#svName')
    pg.click('#sigViewer [data-sv=next]')
    pg.wait_for_function("(n) => document.getElementById('svName').textContent !== n", arg=first)
    check('viewer next', pg.inner_text('#svCounter').strip() == '2 of %d' % total)
    pg.keyboard.press('ArrowLeft')
    pg.wait_for_function("(n) => document.getElementById('svName').textContent === n", arg=first)
    check('viewer arrow key back', True)
    pg.click('#sigViewer [data-sv=sync]')
    check('viewer opens sync details', pg.is_visible('#syncModal'))
    pg.keyboard.press('Escape')
    if pg.is_visible('#syncModal'):
        pg.locator('#syncModal .close-modal-btn').click()
    pg.keyboard.press('Escape')
    pg.wait_for_timeout(200)
    check('viewer closes', not pg.is_visible('#sigViewer'))
    pg.locator('.signature-item', has=pg.locator('h4', has_text='Alpha 05')).locator('[data-sv-open]').click()
    pg.wait_for_function("() => document.getElementById('svName').textContent === 'Alpha 05'")
    check('row preview opens viewer at that signature', True)
    frame_html = pg.frame_locator('#svFrame').locator('body').inner_html()
    check('viewer frame shows the signature', 'Alpha 05' in frame_html)
    pg.keyboard.press('Escape')

    # ------------------------------------------------------------ send mail
    go(pg, '?sort=name')
    check_item(pg, 'Alpha 08')
    dialogs.clear()
    pg.click('#btnSendSelected')
    check('send asks first', dialogs and '1' in dialogs[-1], dialogs)
    check('progress dialog', pg.is_visible('#progressModal'))
    pg.wait_for_function("() => !document.getElementById('btnCloseProgress').classList.contains('btn-disabled')", timeout=30000)
    log = pg.inner_text('#progressLog')
    check('progress log written', len(log.strip().splitlines()) >= 2, log)
    shot(pg, 'send_progress')
    pg.click('#btnCloseProgress')
    pg.wait_for_load_state()
    check('progress closes', not pg.is_visible('#progressModal'))

    # --------------------------------------------------------------- delete
    go(pg, '?sort=name')
    answer['accept'] = False
    check_item(pg, 'Alpha 09')
    pg.click('#btnDeleteSelected')
    pg.wait_for_timeout(300)
    check('delete selected: cancel keeps it', sig_count("name='Alpha 09'") == 1)
    answer['accept'] = True
    with pg.expect_navigation():
        pg.click('#btnDeleteSelected')
    check('delete selected', sig_count("name='Alpha 09'") == 0)
    row = pg.locator('.signature-item', has=pg.locator('h4', has_text='Alpha 02')).first
    with pg.expect_navigation():
        row.locator('button[title="Delete"]').click()
    check('delete one', sig_count("name='Alpha 02'") == 0)
    before = sig_count()
    go(pg, '?search=Beta')
    dialogs.clear()
    with pg.expect_navigation():
        pg.click('button:has-text("Delete All")')
    check('delete all asked with count', dialogs and '(6)' in dialogs[-1], dialogs)
    check('delete all only the filtered list', sig_count() == before - 6 and sig_count("name LIKE 'Beta%'") == 0)
    shot(pg, 'all_signatures')

    # ------------------------------------------------------- normal user
    seed(other, 3, 'Delta')
    login(pg, 'other.user', USER_PW)
    go(pg)
    check('user: only own signatures', pg.inner_text('.card-header .count-badge').strip() == '3')
    check('user: no send button', pg.locator('#btnSendSelected').count() == 0)
    check('user: no tag manager', pg.locator('.tag-manager').count() == 0)
    check('user: no user filter', pg.locator('.filter-bar select[name=user_id]').count() == 0)
    # Own-address rule (2.1.1): a signature with another person's address cannot be saved by a user ...
    pg.locator('.signature-item').first.locator('button[title="Edit"]').click()
    pg.fill('#edit_role', 'Own role')
    with pg.expect_navigation():
        pg.click('#editModal button[type=submit]')
    check('user: edit with another address refused', sig_count("role='Own role' AND user_id=?", other) == 0
          and 'own account' in pg.inner_text('main'))
    # ... with the own address it can.
    db("UPDATE user_signatures SET email = 'Other.User@example.com' WHERE user_id = ?", other)
    go(pg)
    pg.locator('.signature-item').first.locator('button[title="Edit"]').click()
    pg.fill('#edit_role', 'Own role')
    with pg.expect_navigation():
        pg.click('#editModal button[type=submit]')
    check('user: edit own', sig_count("role='Own role' AND user_id=?", other) == 1)
    resp = pg.request.post(BASE + '/all_signatures.php', form={
        'csrf_token': pg.get_attribute('meta[name=csrf-token]', 'content') or '',
        'action': 'delete_one', 'id': str(gamma)})
    check('user: cannot delete another user\'s signature', sig_count('id=?', gamma) == 1, resp.status)
    pg.set_checked('#selectAll', True)
    with pg.expect_navigation():
        pg.click('#btnDeleteSelected')
    check('user: delete selected own', sig_count('user_id=?', other) == 0 and sig_count('id=?', gamma) == 1)

    check('no console errors', not errors, errors[:5])
    check('no requests to other servers', not external, sorted(set(external))[:5])
    br.close()

finish()
