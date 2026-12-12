"""Images: the library list, uploading (names made safe, never overwritten, only
real JPG / PNG / GIF / WEBP up to 5 MB), the full-size view, deleting (only images,
never other files), file names that try to break out of the page, and that only
administrators and technicians get there."""
import base64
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
IMG = os.path.join(APP, 'img')
WORK = tempfile.mkdtemp(prefix='subsig-img-')
RASTER = ('.jpg', '.jpeg', '.png', '.gif', '.webp')


# Tiny real images (8 x 4 pixels), so the test needs no image library.
SAMPLES = {
    'PNG': 'iVBORw0KGgoAAAANSUhEUgAAAAgAAAAECAIAAAA8r+mnAAAAFklEQVR4XmNUTX7NgA0wYRVlYCBDAgCPNAF7VOauXwAAAABJRU5ErkJggg==',
    'JPEG': '/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0aHBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/2wBDAQkJCQwLDBgNDRgyIRwhMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjL/wAARCAAEAAgDASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwDn6KKK/RT5o//Z',
    'GIF': 'R0lGODdhCAAEAIEAACVj6wAAAAAAAAAAACwAAAAACAAEAAAIDAABCBxIsKDBgwQDAgA7',
    'WEBP': 'UklGRjoAAABXRUJQVlA4IC4AAADQAQCdASoIAAQAAUAmJaACdLoB+AADsAD+71Ev/ucD2cD2cD+Ov/5sCBmh86AA',
}


def image_bytes(fmt):
    return base64.b64decode(SAMPLES[fmt])


def write(name, data):
    path = os.path.join(WORK, name)
    with open(path, 'wb') as f:
        f.write(data)
    return path


def library():
    return sorted(f for f in os.listdir(IMG) if f.lower().endswith(RASTER))


def csrf(pg):
    return pg.evaluate("(document.querySelector('meta[name=csrf-token]') || {}).content"
                       " || (document.querySelector('input[name=csrf_token]') || {}).value || ''")


def row_of(pg, filename):
    return pg.locator('tbody tr', has=pg.locator('code', has_text=filename)).first


def upload(pg, files):
    pg.goto(BASE + '/admin_images.php')
    pg.locator('button:has-text("Upload Images")').first.click()
    pg.set_input_files('#importModal input[type=file]', files)
    with pg.expect_navigation():
        pg.locator('#importModal button[type=submit]').click()
    pg.wait_for_load_state()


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
    add_user('img.user', 'user')
    add_user('img.tech', 'technician')

    login(pg, 'img.user', USER_PW)
    pg.goto(BASE + '/admin_images.php')
    check('user: refused', 'admin_images.php' not in pg.url, pg.url)
    login(pg, 'img.tech', USER_PW)
    pg.goto(BASE + '/admin_images.php')
    check('technician: opens', 'admin_images.php' in pg.url)
    login(pg)

    # ---------------------------------------------------------------- list
    pg.goto(BASE + '/admin_images.php')
    shipped = library()
    listed = [c.inner_text() for c in pg.locator('tbody tr code').all()]
    check('all raster images listed', sorted(listed) == shipped, (listed, shipped))
    check('vector files not listed', not any(n.endswith('.svg') for n in listed))
    check('count shown', str(len(shipped)) in pg.inner_text('main'))

    # ------------------------------------------------------------- upload
    pg.locator('button:has-text("Upload Images")').first.click()
    check('upload dialog opens', pg.is_visible('#importModal'))
    pg.locator('#importModal button:has-text("Cancel")').click()
    check('upload dialog closes', not pg.is_visible('#importModal'))

    logo = write('My Logo!.PNG', image_bytes('PNG'))
    photo = write('team photo.jpg', image_bytes('JPEG'))
    anim = write('wave.gif', image_bytes('GIF'))
    modern = write('banner.webp', image_bytes('WEBP'))
    fake = write('fake.jpg', b'<?php echo 1; ?> not an image')
    svg = write('vector.svg', b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>')
    pg.goto(BASE + '/admin_images.php')
    pg.locator('button:has-text("Upload Images")').first.click()
    pg.set_input_files('#importModal input[type=file]', [logo, photo, anim, modern, fake, svg])
    check('chosen files counted', '6' in pg.inner_text('#uploadText'))
    with pg.expect_navigation():
        pg.locator('#importModal button[type=submit]').click()
    pg.wait_for_load_state()
    text = pg.inner_text('main')
    check('upload: four images saved', 'Successfully uploaded 4 image(s).' in text, text[:400])
    check('upload: fake image refused', 'fake.jpg: The content does not match the file type.' in text)
    check('upload: vector files refused', 'vector.svg: Only JPG, PNG, GIF and WEBP are allowed.' in text)
    now = library()
    check('names made safe', 'mylogo.png' in now and 'teamphoto.jpg' in now and 'wave.gif' in now and 'banner.webp' in now, now)
    check('nothing else stored', not any(n.startswith('fake') for n in os.listdir(IMG)) and not os.path.exists(os.path.join(IMG, 'vector.svg')))
    check('newest first', pg.locator('tbody tr code').first.inner_text() in ('mylogo.png', 'teamphoto.jpg', 'wave.gif', 'banner.webp'))

    upload(pg, [logo])
    again = [n for n in library() if n.startswith('mylogo')]
    check('never overwritten', len(again) == 2, again)
    big = write('huge.png', image_bytes('PNG') + b'\0' * (5 * 1024 * 1024 + 10))
    upload(pg, [big])
    check('size limit', 'huge.png: File is too large' in pg.inner_text('main'), pg.inner_text('main')[:300])

    # ------------------------------------------------------- full size view
    pg.goto(BASE + '/admin_images.php')
    row_of(pg, 'wave.gif').locator('img').click()
    pg.wait_for_timeout(300)
    check('view: opens', pg.is_visible('#lightboxOverlay') and 'wave.gif' in pg.inner_text('#lightboxCaption'))
    check('view: shows the image', 'wave.gif' in (pg.get_attribute('#lightboxImage', 'src') or ''))
    pg.locator('#lightboxClose').click()
    pg.wait_for_timeout(200)
    check('view: closes', not pg.is_visible('#lightboxOverlay'))
    row_of(pg, 'wave.gif').locator('button[title="View Full Image"]').click()
    pg.wait_for_timeout(300)
    pg.mouse.click(30, 30)
    pg.wait_for_timeout(200)
    check('view: click outside closes', not pg.is_visible('#lightboxOverlay'))

    # A file name made to break out of the page (put there by other means than the upload).
    evil = "x');alert(1);('.png"
    with open(os.path.join(IMG, evil), 'wb') as f:
        f.write(image_bytes('PNG'))
    dialogs.clear()
    pg.goto(BASE + '/admin_images.php')
    row_of(pg, "alert(1)").locator('img').click()
    pg.wait_for_timeout(400)
    check('odd file names stay text', not [d for d in dialogs if d[0] == 'alert'], dialogs)
    check('odd file names: caption is the name', evil in (pg.inner_text('#lightboxCaption') if pg.is_visible('#lightboxCaption') else ''))
    pg.keyboard.press('Escape')
    os.remove(os.path.join(IMG, evil))

    # -------------------------------------------------------------- delete
    pg.goto(BASE + '/admin_images.php')
    answer['accept'] = False
    row_of(pg, 'banner.webp').locator('button.btn-danger').click()
    pg.wait_for_timeout(300)
    check('delete asks first', os.path.exists(os.path.join(IMG, 'banner.webp')))
    answer['accept'] = True
    row_of(pg, 'banner.webp').locator('button.btn-danger').click()
    pg.wait_for_load_state()
    check('deleted', not os.path.exists(os.path.join(IMG, 'banner.webp')) and 'Image deleted successfully.' in pg.inner_text('main'))
    token = csrf(pg)
    for target in ('../index.php', 'subsig.svg', '.htaccess', '../templates/signature_pro.html'):
        resp = pg.request.post(BASE + '/admin_images.php', form={'csrf_token': token, 'action': 'delete_image', 'image': target})
        check('delete refused: ' + target, 'Image not found!' in resp.text())
    check('other files kept', all(os.path.exists(os.path.join(APP, f)) for f in ('index.php', 'img/subsig.svg', 'img/.htaccess', 'templates/signature_pro.html')))
    resp = pg.request.post(BASE + '/admin_images.php', form={'action': 'delete_image', 'image': 'wave.gif'})
    check('CSRF refused', resp.status == 403 and os.path.exists(os.path.join(IMG, 'wave.gif')), resp.status)

    check('no console errors', not errors, errors[:5])
    check('no requests to other servers', not external, sorted(set(external))[:5])
    br.close()

finish()
