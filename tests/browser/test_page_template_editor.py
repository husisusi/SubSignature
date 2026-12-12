"""Template editor: what is loaded (default, ?edit=, invalid names), placeholders,
the live preview with and without optional values, the template check with its
"Add rule" fix, the "hide when empty" tools, creating and saving (active content
removed, PHP and duplicates refused, size limit), Clear All / Reset Default, the
mail wrapper, the editor language and colour theme - without console errors and
without requests to other servers."""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import *  # noqa: E402,F401,F403
from playwright.sync_api import sync_playwright  # noqa: E402

errors = []
external = []
dialogs = []
answer = {'accept': True}
TPL = os.path.join(APP, 'templates')

# The editor object (Jodit): exposed by the page script for tests and tools.
EDITOR = "(window.SubSigTemplateEditor ? window.SubSigTemplateEditor.editor() : editorInstance)"


def value(pg):
    return pg.evaluate("() => %s.value" % EDITOR)


def set_value(pg, html):
    pg.evaluate("(h) => { const ed = %s; ed.value = h; ed.synchronizeValues(); }" % EDITOR, html)
    pg.wait_for_timeout(300)


def open_editor(pg, query=''):
    pg.goto(BASE + '/template_editor.php' + query)
    pg.wait_for_selector('.jodit-wysiwyg')
    pg.wait_for_timeout(500)


def main_text(pg):
    return pg.inner_text('main')


with sync_playwright() as p:
    br = launch(p)
    ctx = br.new_context(viewport={'width': 1400, 'height': 1000}, locale='en-US')
    pg = ctx.new_page()
    watch(pg, errors, external)

    def on_dialog(d):
        dialogs.append((d.type, d.message))
        d.accept() if answer['accept'] else d.dismiss()
    pg.on('dialog', on_dialog)

    install(pg)
    login(pg)

    # ----------------------------------------------------------- loading
    open_editor(pg)
    check('tab of the section is current', pg.locator('.section-tabs a[aria-current=page][href="template_editor.php"]').count() == 1)
    check('default template loaded', pg.input_value('#template_selector') == 'signature_default.html')
    check('name from the file', pg.input_value('#template_name') == 'Default')
    check('save enabled for an existing file', not pg.locator('#saveExistingBtn').is_disabled())
    check('existing file field', pg.input_value('#existing_file') == 'signature_default.html')
    check('content loaded', '{{NAME}}' in value(pg))
    check('mail wrapper can be chosen', pg.locator('#template_selector option[value="email_notification.html"]').count() == 1)
    open_editor(pg, '?edit=signature_pro.html')
    check('?edit loads that template', pg.input_value('#template_selector') == 'signature_pro.html' and pg.input_value('#template_name') == 'Pro')
    open_editor(pg, '?edit=../includes/config.php')
    check('invalid name refused', 'Template not found or invalid filename.' in main_text(pg))
    check('invalid name: nothing to overwrite', pg.locator('#saveExistingBtn').is_disabled() and pg.input_value('#existing_file') == '')

    # ------------------------------------------------------ live preview
    open_editor(pg)
    set_value(pg, '<p><b>{{NAME}}</b></p><p>Title: {{ROLE}}</p><p>Mobile: {{MOBILE}}</p><p>{{COMPANY}}</p>')
    preview = pg.inner_text('#live_preview')
    check('preview: sample values', 'John Doe' in preview and 'Senior Developer' in preview and '+49 170 1234567' in preview, preview)
    check('preview: company sample while not configured', 'Example Company Ltd.' in preview, preview)
    pg.check('#previewEmpty')
    pg.wait_for_timeout(200)
    preview = pg.inner_text('#live_preview')
    check('preview: optional values empty', 'Senior Developer' not in preview and '+49 170' not in preview and 'John Doe' in preview, preview)
    pg.uncheck('#previewEmpty')
    # Hostile markup in the editor: it must never run - neither in the editor nor in the preview.
    before = len(errors)
    dialogs.clear()
    set_value(pg, '<p>{{NAME}}</p><img src="x" onerror="alert(1)"><script>alert(2)</script>')
    pg.wait_for_timeout(500)
    check('preview: active content removed', pg.locator('#live_preview script').count() == 0
          and pg.locator('#live_preview [onerror]').count() == 0)
    check('hostile markup never runs', not [d for d in dialogs if d[0] == 'alert'], dialogs)
    # The browser reports the blocked handler (Content-Security-Policy): expected here, not an error.
    blocked = [e for e in errors[before:] if 'Content Security Policy' in str(e)]
    del errors[before:before + len(blocked)]

    # --------------------------------------------------- template check
    set_value(pg, '<p>{{NAME}}</p><p>Tel: {{PHONE}}</p><p>Mobile: {{MOBILE}}</p>')
    check('check: fields without a rule listed', pg.is_visible('#templateCheck') and '{{PHONE}}' in pg.inner_text('#templateCheck')
          and '{{MOBILE}}' in pg.inner_text('#templateCheck'), pg.inner_text('#templateCheck') if pg.is_visible('#templateCheck') else '')
    pg.locator('#templateCheck button[data-fix="PHONE"]').click()
    pg.wait_for_timeout(300)
    check('check: "Add rule" adds the rule', 'data-if-filled="PHONE"' in value(pg), value(pg))
    check('check: fixed field gone from the list', '{{PHONE}}' not in pg.inner_text('#templateCheck'))
    pg.locator('#templateCheck button[data-fix="MOBILE"]').click()
    pg.wait_for_timeout(300)
    check('check: hidden when nothing is left', not pg.is_visible('#templateCheck'))
    pg.check('#previewEmpty')
    pg.wait_for_timeout(200)
    check('rule works in the preview', 'Tel:' not in pg.inner_text('#live_preview') and 'Mobile:' not in pg.inner_text('#live_preview'))
    pg.uncheck('#previewEmpty')

    # ------------------------------------------- "hide when empty" tools
    set_value(pg, '<p>{{NAME}}</p><p>Web: {{WEBSITE}}</p>')
    pg.locator('.jodit-wysiwyg p', has_text='Web:').click()
    pg.select_option('#hideField', 'WEBSITE')
    pg.locator('.hide-tool button', has_text='Whole line').click()
    pg.wait_for_timeout(300)
    check('line rule added', 'data-if-filled="WEBSITE"' in value(pg), value(pg))
    pg.locator('.jodit-wysiwyg p', has_text='Web:').click()
    pg.locator('.hide-tool button', has_text='Remove line rule').click()
    pg.wait_for_timeout(300)
    check('line rule removed', 'data-if-filled' not in value(pg), value(pg))
    pg.locator('.hide-tool button', has_text='Whole line').click()
    pg.wait_for_timeout(300)
    check('tool explains a missing cursor position', pg.locator('.alert-error, .subsig-alert-error, [role=alert]').count() > 0 or 'data-if-filled' in value(pg))

    # placeholders
    set_value(pg, '<p>X</p>')
    pg.locator('.jodit-wysiwyg p', has_text='X').click()
    pg.keyboard.press('End')
    pg.locator('.placeholders button', has_text='{{MOBILE_CLEAN}}').click()
    pg.wait_for_timeout(200)
    check('placeholder inserted', '{{MOBILE_CLEAN}}' in value(pg), value(pg))
    pg.locator('.placeholders button', has_text='{{#CUSTOM}}').click()
    pg.wait_for_timeout(200)
    check('optional section inserted', '{{#CUSTOM}}' in value(pg) and '{{/CUSTOM}}' in value(pg), value(pg))

    # --------------------------------------------- clear / reset default
    answer['accept'] = False
    pg.locator('button:has-text("Clear All")').click()
    pg.wait_for_timeout(200)
    check('clear asks first', dialogs and dialogs[-1][0] == 'confirm' and '{{MOBILE_CLEAN}}' in value(pg))
    answer['accept'] = True
    pg.locator('button:has-text("Clear All")').click()
    pg.wait_for_timeout(300)
    check('clear empties the editor', value(pg).strip() in ('', '<p><br></p>'), value(pg))
    pg.locator('button:has-text("Reset Default")').click()
    pg.wait_for_timeout(300)
    check('reset loads the starter template', '{{NAME}} | {{ROLE}}' in value(pg), value(pg))

    # ------------------------------------------------------- create / save
    open_editor(pg)
    pg.select_option('#template_selector', '')
    pg.wait_for_timeout(500)
    check('new: name empty', pg.input_value('#template_name') == '')
    check('new: nothing to overwrite', pg.locator('#saveExistingBtn').is_disabled())
    pg.locator('#saveNewBtn').click()
    pg.wait_for_timeout(300)
    check('new: name required (checked in the page)', 'template_editor.php' in pg.url and not os.path.exists(os.path.join(TPL, 'signature_.html')))
    set_value(pg, '<div><b>{{NAME}}</b> {{EMAIL}}<script>alert(1)</script><a href="javascript:alert(2)">x</a></div>')
    pg.fill('#template_name', 'Test Brand')
    with pg.expect_navigation():
        pg.locator('#saveNewBtn').click()
    pg.wait_for_selector('.jodit-wysiwyg')
    created = os.path.join(TPL, 'signature_test_brand.html')
    check('created', 'Template created: signature_test_brand.html' in main_text(pg) and os.path.exists(created), main_text(pg)[:300])
    content = open(created).read() if os.path.exists(created) else ''
    check('active content removed on save', '<script' not in content and not re.search(r'href="\s*javascript:', content, re.I) and '{{NAME}}' in content, content)
    check('after create: the new file is open', pg.input_value('#existing_file') == 'signature_test_brand.html' and not pg.locator('#saveExistingBtn').is_disabled())
    check('after create: listed', pg.locator('#template_selector option[value="signature_test_brand.html"]').count() == 1)

    set_value(pg, '<div>{{NAME}} UPDATED</div>')
    with pg.expect_navigation():
        pg.locator('#saveExistingBtn').click()
    pg.wait_for_selector('.jodit-wysiwyg')
    check('saved', 'Template updated: signature_test_brand.html' in main_text(pg) and 'UPDATED' in open(created).read())

    pg.fill('#template_name', 'Test Brand')
    with pg.expect_navigation():
        pg.locator('#saveNewBtn').click()
    pg.wait_for_selector('.jodit-wysiwyg')
    check('duplicate name refused', 'Template with this name already exists!' in main_text(pg))

    open_editor(pg, '?edit=signature_test_brand.html')
    token = pg.evaluate("document.querySelector('input[name=csrf_token]').value")
    resp = pg.request.post(BASE + '/template_editor.php', form={
        'csrf_token': token, 'action': 'save_existing', 'existing_file': 'signature_test_brand.html',
        'template_name': 'Test Brand', 'template_content': '<div><?php echo 1; ?></div>'})
    check('PHP refused', 'processing instructions are not allowed' in resp.text() and '<?php' not in open(created).read())
    resp = pg.request.post(BASE + '/template_editor.php', form={
        'csrf_token': token, 'action': 'save_existing', 'existing_file': '../index.php',
        'template_name': 'X', 'template_content': '<div>x</div>'})
    check('other files refused', 'Security Error: Invalid file path.' in resp.text())
    resp = pg.request.post(BASE + '/template_editor.php', form={
        'csrf_token': token, 'action': 'save_existing', 'existing_file': 'signature_test_brand.html',
        'template_name': 'X', 'template_content': '<div>' + 'x' * 530000 + '</div>'})
    check('size limit', 'Template is too large (max 512 KB).' in resp.text())
    resp = pg.request.post(BASE + '/template_editor.php', form={
        'action': 'save_existing', 'existing_file': 'signature_test_brand.html', 'template_name': 'X', 'template_content': '<div>csrf</div>'})
    check('CSRF refused', resp.status == 403 and 'csrf' not in open(created).read())

    # ------------------------------------------------ language and theme
    open_editor(pg, '?edit=email_notification.html')
    check('mail wrapper opens', pg.input_value('#existing_file') == 'email_notification.html')
    pg.click('.user-menu-toggle')
    pg.click('#userMenuPanel .theme-switch button[data-mode=dark]')
    pg.wait_for_timeout(800)
    check('dark theme: editor rebuilt dark', pg.locator('.jodit_theme_dark, .jodit-container.jodit_theme_dark').count() > 0)
    check('dark theme: content kept', 'email' in value(pg).lower() or len(value(pg)) > 50)
    pg.click('#userMenuPanel .theme-switch button[data-mode=light]')
    pg.keyboard.press('Escape')

    check('no console errors', not errors, errors[:5])
    check('no requests to other servers', not external, sorted(set(external))[:5])
    br.close()

finish()
