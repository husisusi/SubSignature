"""Unsaved-changes warning (js/unsaved.js): template editor with Jodit (load, theme
switch, typing, leave / stay, switching templates, Ctrl+S, failed save), settings
and generator forms, pages without a watched form. Saving a template happens in
the copy of public_html/ that run.py serves, never in the project."""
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
    seen = []
    answer = {'v': False}

    def on_dialog(d):
        seen.append((d.type, d.message))
        d.accept() if answer['v'] else d.dismiss()
    pg.on('dialog', on_dialog)
    install(pg)
    login(pg)

    def dirty():
        return pg.evaluate("() => window.SubSigUnsaved.isDirty()")

    # --- template editor: clean after loading, also after a theme change
    pg.goto(BASE + '/template_editor.php?edit=signature_pro.html')
    pg.wait_for_selector('.jodit-wysiwyg')
    pg.wait_for_timeout(500)
    check('editor: clean after load', not dirty())
    check('editor: badge hidden', not pg.is_visible('#unsavedBadge'))
    pg.click('.nav-link[href="all_signatures.php"]')
    pg.wait_for_load_state()
    check('editor: no question when nothing changed', not seen and pg.url.endswith('all_signatures.php'), (seen, pg.url))

    pg.goto(BASE + '/template_editor.php?edit=signature_pro.html')
    pg.wait_for_selector('.jodit-wysiwyg')
    pg.wait_for_timeout(500)
    pg.click('.user-menu-toggle')
    pg.click('#userMenuPanel .theme-switch button[data-mode=dark]')
    pg.wait_for_timeout(800)
    check('editor: theme switch keeps it clean', not dirty())
    pg.click('#userMenuPanel .theme-switch button[data-mode=light]') if pg.is_visible('#userMenuPanel') else None
    pg.keyboard.press('Escape')
    pg.wait_for_timeout(600)

    # --- typing makes it dirty, leaving asks, Cancel stays
    pg.click('.jodit-wysiwyg')
    pg.keyboard.press('End')
    pg.keyboard.type(' XYZ')
    pg.wait_for_timeout(300)
    check('editor: dirty after typing', dirty())
    check('editor: badge shown', pg.is_visible('#unsavedBadge'))
    shot(pg, 'unsaved_badge')
    seen.clear()
    answer['v'] = False
    pg.click('.nav-link[href="generator.php"]')
    pg.wait_for_timeout(800)
    check('editor: browser asks before leaving', seen and seen[-1][0] == 'beforeunload', seen)
    check('editor: Cancel stays on page', 'template_editor.php' in pg.url, pg.url)
    check('editor: text still there', 'XYZ' in pg.evaluate("() => (window.SubSigTemplateEditor ? SubSigTemplateEditor.value() : editorInstance.value)"))

    # --- switching template asks; Cancel keeps text and selection
    seen.clear()
    before = pg.input_value('#template_selector')
    pg.select_option('#template_selector', 'signature_compact.html')
    pg.wait_for_timeout(500)
    check('switch: asks first', seen and seen[-1][0] == 'confirm', seen)
    check('switch: Cancel restores choice', pg.input_value('#template_selector') == before)
    check('switch: Cancel keeps text', 'XYZ' in pg.evaluate("() => (window.SubSigTemplateEditor ? SubSigTemplateEditor.value() : editorInstance.value)"))
    # OK -> loads, clean again
    answer['v'] = True
    seen.clear()
    pg.select_option('#template_selector', 'signature_compact.html')
    pg.wait_for_timeout(1000)
    check('switch: OK loads other template', 'XYZ' not in pg.evaluate("() => (window.SubSigTemplateEditor ? SubSigTemplateEditor.value() : editorInstance.value)"))
    check('switch: clean after load', not dirty())
    answer['v'] = False

    # --- name field counts too
    pg.fill('#template_name', 'Compact X')
    check('name change is a change', dirty())
    pg.fill('#template_name', 'Compact')
    check('name back = clean', not dirty())

    # --- Ctrl+S saves without question
    pg.click('.jodit-wysiwyg')
    pg.keyboard.press('End')
    pg.keyboard.type(' SAVEDTEXT')
    pg.wait_for_timeout(300)
    seen.clear()
    with pg.expect_navigation():
        pg.keyboard.press('Control+s')
    pg.wait_for_selector('.jodit-wysiwyg')
    pg.wait_for_timeout(500)
    check('Ctrl+S: no question', not [d for d in seen if d[0] == 'beforeunload'], seen)
    check('Ctrl+S: saved', 'SAVEDTEXT' in pg.evaluate("() => (window.SubSigTemplateEditor ? SubSigTemplateEditor.value() : editorInstance.value)") and 'updated' in pg.inner_text('main').lower(),
          pg.inner_text('main')[:200])
    check('Ctrl+S: clean after save', not dirty())

    # --- failed save keeps the text and counts as unsaved
    pg.goto(BASE + '/template_editor.php')
    pg.wait_for_selector('.jodit-wysiwyg')
    pg.wait_for_timeout(400)
    pg.fill('#template_name', 'Pro')          # exists already -> "already exists"
    pg.click('#saveNewBtn')
    pg.wait_for_load_state()
    pg.wait_for_selector('.jodit-wysiwyg')
    pg.wait_for_timeout(500)
    check('failed save: error shown', 'already exists' in pg.inner_text('main'), pg.inner_text('main')[:200])
    check('failed save: counts as unsaved', dirty() and pg.is_visible('#unsavedBadge'))

    # --- plain forms (leave the unsaved editor: answer "Leave")
    answer['v'] = True
    pg.goto(BASE + '/admin_config.php')
    answer['v'] = False
    pg.wait_for_load_state('load')
    check('settings: clean after load', not dirty())
    pg.fill('input[name=company_company]', 'Changed GmbH')
    check('settings: dirty after typing', dirty())
    seen.clear()
    pg.click('.nav-link[href="admin_logs.php"]')
    pg.wait_for_timeout(800)
    check('settings: asks before leaving', seen and seen[-1][0] == 'beforeunload', seen)
    check('settings: stays', 'admin_config.php' in pg.url)
    seen.clear()
    pg.click('button:has-text("Save Configuration")')
    pg.wait_for_load_state()
    check('settings: saving never asks', not seen, seen)
    check('settings: clean after save', not dirty())
    # Leave anyway (accept)
    pg.fill('input[name=company_company]', 'Other GmbH')
    answer['v'] = True
    seen.clear()
    pg.click('.nav-link[href="admin_logs.php"]')
    pg.wait_for_load_state()
    check('settings: Leave goes on', pg.url.endswith('admin_logs.php') and seen, (pg.url, seen))
    answer['v'] = False

    # generator: typing then menu link
    pg.goto(BASE + '/generator.php')
    pg.wait_for_load_state('load')
    check('generator: clean after load', not dirty())
    pg.fill('#inp_name', 'Somebody')
    seen.clear()
    pg.click('.nav-link[href="all_signatures.php"]')
    pg.wait_for_timeout(800)
    check('generator: asks', seen and seen[-1][0] == 'beforeunload', seen)

    # page without watched form: never asks
    answer['v'] = True
    pg.goto(BASE + '/about.php')
    answer['v'] = False
    seen.clear()
    pg.click('.nav-link[href="all_signatures.php"]')
    pg.wait_for_load_state()
    check('other pages: no question', not seen)

    check('no console errors', not errors, errors[:5])
    check('no requests to other servers', not external, sorted(set(external))[:5])
    br.close()
finish()
