"""Scheduled LDAP import (2.1): the card on admin_config.php (administrators only),
switching on only with a stored LDAP connection, saving and checking every value,
preview / run now / run anyway, the status of the last run (escaped), the health
check row, the note on the LDAP page, the settings finder, CSRF, the reset of the
LDAP configuration and the command line script tools/ldap_sync.php.

There is no directory server in the test: a run ends with "extension not
installed" or a connection error - both are recorded as a failed run."""
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import *  # noqa: E402,F401,F403
from playwright.sync_api import sync_playwright  # noqa: E402

errors = []
external = []
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
SCRIPT = os.path.join(ROOT, 'tools', 'ldap_sync.php')


def setting(key):
    rows = db("SELECT setting_value FROM system_settings WHERE setting_key=?", key)
    return rows[0][0] if rows else None


def put(key, value):
    db("INSERT OR REPLACE INTO system_settings (setting_key, setting_value) VALUES (?, ?)", key, value)


def switch(pg, name, on):
    box = pg.locator('#cfg-ldap-schedule input[type=checkbox][name=%s]' % name)
    if box.is_checked() != on:
        box.locator('xpath=..').click()


def save(pg):
    with pg.expect_navigation():
        pg.locator('#cfg-ldap-schedule button[type=submit]', has_text='Save').click()
    pg.wait_for_load_state()
    return pg.inner_text('main')


def press(pg, mode):
    with pg.expect_navigation():
        pg.locator('#cfg-ldap-schedule button[name=mode][value=%s]' % mode).click()
    pg.wait_for_load_state()
    return pg.inner_text('main')


AS_ROOT = hasattr(os, 'geteuid') and os.geteuid() == 0
_copy = []


def readable_copy():
    """Copy of tools/ and the tested public_html that "nobody" can read (root runs only)."""
    if not _copy:
        import shutil
        import tempfile
        base = tempfile.mkdtemp(prefix='subsig-cli-')
        shutil.copytree(os.path.join(ROOT, 'tools'), os.path.join(base, 'tools'))
        shutil.copytree(APP, os.path.join(base, 'public_html'))
        for dirpath, dirnames, filenames in os.walk(base):
            os.chmod(dirpath, 0o755)
            for name in filenames:
                os.chmod(os.path.join(dirpath, name), 0o644)
        _copy.append(os.path.join(base, 'tools', 'ldap_sync.php'))
    return _copy[0]


def cli(*args, as_root=False):
    """Runs the script like cron would: as the owner of the data directory.
    When the suite itself runs as root (containers), the data directory is
    handed to "nobody" and the script runs as that user."""
    env = dict(os.environ, SUBSIG_DATA_DIR=DATA)
    cmd = ['php', SCRIPT] + list(args)
    if AS_ROOT and not as_root:
        subprocess.run(['chown', '-R', 'nobody', DATA], check=True)
        os.chmod(os.path.dirname(DATA), 0o711)   # temp parent folder: let "nobody" pass through
        cmd = ['runuser', '-u', 'nobody', '--', 'php', readable_copy()] + list(args)
    r = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=60)
    return r.returncode, r.stdout + r.stderr


def csrf(pg):
    return pg.evaluate("document.querySelector('input[name=csrf_token]').value")


with sync_playwright() as p:
    br = launch(p)
    ctx = br.new_context(viewport={'width': 1400, 'height': 900}, locale='en-US')
    pg = ctx.new_page()
    watch(pg, errors, external)
    pg.on('dialog', lambda d: d.accept())

    install(pg)
    add_user('tess.tech', 'technician')

    # ------------------------------------------------------------ technician
    login(pg, 'tess.tech', USER_PW)
    pg.goto(BASE + '/admin_ldap.php')
    note = pg.inner_text('.ldap-schedule-note')
    check('LDAP page: note for technicians', 'Scheduled import: off.' in note, note)
    check('LDAP page: no settings link for technicians', pg.locator('.ldap-schedule-note a').count() == 0)
    pg.goto(BASE + '/admin_config.php')
    check('technician: settings refused', 'admin_config.php' not in pg.url, pg.url)

    # ---------------------------------------------------- admin, no connection
    login(pg)
    pg.goto(BASE + '/admin_config.php')
    card = pg.locator('#cfg-ldap-schedule')
    check('card shown', card.count() == 1)
    check('no connection: hint with link', card.locator('a[href="admin_ldap.php#ldap-connection"]').count() == 1)
    check('no connection: no run buttons', card.locator('button[name=mode]').count() == 0)
    check('defaults: off, daily, new entries on, deactivation off, brake 20 %',
          not card.locator('input[name=enabled][type=checkbox]').is_checked()
          and pg.input_value('#sched_interval') == '24'
          and card.locator('input[name=create_new][type=checkbox]').is_checked()
          and not card.locator('input[name=deactivate][type=checkbox]').is_checked()
          and pg.input_value('#sched_brake') == '20')
    check('settings finder lists the schedule', pg.locator('#settingsResults li[data-search*="cron"] a[href="#cfg-ldap-schedule"]').count() == 1)
    code_line = (card.locator('.sched-code').text_content() or '').strip()
    check('cron example', code_line.startswith('0,15,30,45 * * * * www-data php ') and code_line.endswith('ldap_sync.php --quiet'), code_line)

    switch(pg, 'enabled', True)
    pg.select_option('#sched_interval', '6')
    text = save(pg)
    check('switching on without connection refused', 'Please save the LDAP connection settings first' in text, text[:300])
    check('stays off, other values saved', setting('ldap_sched_enabled') == '0' and setting('ldap_sched_interval') == '6')

    # ------------------------------------------------ with a stored connection
    for k, v in (('host', '127.0.0.1'), ('port', '9'), ('encryption', 'none'), ('base_dn', 'dc=example,dc=com')):
        put('ldap_' + k, v)
    pg.goto(BASE + '/admin_config.php')
    check('connection stored: no hint', pg.locator('#cfg-ldap-schedule a[href="admin_ldap.php#ldap-connection"]').count() == 0)
    check('run buttons shown', pg.locator('#cfg-ldap-schedule button[name=mode]').count() == 2)
    check('no "run anyway" without a blocked run', pg.locator('#cfg-ldap-schedule button[value=force]').count() == 0)
    switch(pg, 'enabled', True)
    switch(pg, 'create_new', False)
    switch(pg, 'deactivate', True)
    pg.select_option('#sched_brake', '30')
    pg.select_option('#sched_target', 'auto')
    text = save(pg)
    check('saved', 'Scheduled LDAP import saved.' in text, text[:300])
    for k, v in (('enabled', '1'), ('interval', '6'), ('create_new', '0'), ('deactivate', '1'), ('brake', '30'), ('target', 'auto')):
        check('stored: ' + k, setting('ldap_sched_' + k) == v, (k, setting('ldap_sched_' + k)))
    check('switch-on time noted', int(setting('ldap_sched_enabled_at') or '0') > 0)
    check('page shows the saved values', pg.locator('#cfg-ldap-schedule input[name=enabled][type=checkbox]').is_checked()
          and pg.input_value('#sched_interval') == '6' and pg.input_value('#sched_brake') == '30')
    check('no run yet', 'No run yet.' in pg.inner_text('#cfg-ldap-schedule'))

    pg.goto(BASE + '/admin_ldap.php')
    note = pg.inner_text('.ldap-schedule-note')
    check('LDAP page: note shows on + interval', 'Scheduled import: on (Every 6 hours).' in note, note)
    check('LDAP page: settings link for admins', pg.locator('.ldap-schedule-note a[href="admin_config.php#cfg-ldap-schedule"]').count() == 1)

    # ------------------------------------------------------- server-side checks
    pg.goto(BASE + '/admin_config.php')
    token = csrf(pg)
    resp = pg.request.post(BASE + '/admin_config.php', form={
        'action': 'ldap_schedule_save', 'csrf_token': token, 'enabled': '1', 'interval': '2', 'brake': '99',
        'target': '1 OR 1=1', 'template': '../../etc/passwd'})
    body = resp.text()
    check('wrong values refused', all(m in body for m in ('Please choose an interval from the list.',
          'Please choose a safety brake value from the list.', 'The selected user does not exist or is not active.', 'Template not found!')), body[:500])
    check('wrong values keep the stored ones', (setting('ldap_sched_interval'), setting('ldap_sched_brake'), setting('ldap_sched_target'),
          setting('ldap_sched_template')) == ('6', '30', 'auto', ''))
    resp = pg.request.post(BASE + '/admin_config.php', form={'action': 'ldap_schedule_save', 'enabled': '0', 'interval': '1', 'brake': '0', 'target': 'auto'})
    check('CSRF: save refused', resp.status == 403 and setting('ldap_sched_enabled') == '1', resp.status)
    resp = pg.request.post(BASE + '/admin_config.php', form={'action': 'ldap_schedule_run', 'mode': 'run'})
    check('CSRF: run refused', resp.status == 403 and setting('ldap_sched_last_run') is None, resp.status)

    # ------------------------- a technician changes the LDAP settings: paused
    login(pg, 'tess.tech', USER_PW)
    pg.goto(BASE + '/admin_ldap.php')
    resp = pg.request.post(BASE + '/admin_ldap.php', form={
        'action': 'save', 'csrf_token': csrf(pg), 'preset': 'openldap', 'host': 'ldap.example.net', 'port': '389',
        'encryption': 'none', 'verify_cert': '1', 'bind_dn': '', 'bind_pass': '', 'base_dn': 'dc=example,dc=net'})
    check('technician: LDAP settings saved, schedule paused', 'LDAP settings saved.' in resp.text()
          and 'paused until an administrator approves' in resp.text(), resp.text()[:300])
    events = [r[0] for r in db("SELECT event_type FROM security_events WHERE event_type = 'LDAP_SCHEDULE_PAUSED'")]
    check('security log: paused', len(events) == 1, events)
    login(pg)
    pg.goto(BASE + '/admin_config.php')
    card = pg.inner_text('#cfg-ldap-schedule')
    check('admin sees: paused, settings changed', 'Paused: the LDAP settings were changed.' in card, card[:400])
    check('health: paused', 'must be approved by an administrator' in pg.inner_text('#cfg-status'))
    text = press(pg, 'run')
    check('run refused while not approved', 'changed after an administrator approved' in text, text[:300])
    last = json.loads(setting('ldap_sched_last_result') or '{}')
    check('refused run recorded', last.get('code') == 'config_changed', last)
    code, out = cli('--now')
    check('cli: refused while not approved', code == 2 and 'approved' in out, (code, out))
    text = save(pg)
    check('admin saves: approved again', 'Scheduled LDAP import saved.' in text and 'Paused:' not in pg.inner_text('#cfg-ldap-schedule'))
    # Back to the test connection; an administrator saving on the LDAP page approves directly.
    for k, v in (('host', '127.0.0.1'), ('port', '9'), ('encryption', 'none'), ('base_dn', 'dc=example,dc=com'), ('preset', 'ad')):
        put('ldap_' + k, v)
    pg.goto(BASE + '/admin_ldap.php')
    resp = pg.request.post(BASE + '/admin_ldap.php', form={
        'action': 'save', 'csrf_token': csrf(pg), 'preset': 'ad', 'host': '127.0.0.1', 'port': '9',
        'encryption': 'none', 'verify_cert': '1', 'bind_dn': '', 'bind_pass': '', 'base_dn': 'dc=example,dc=com'})
    check('admin saving LDAP settings approves them', 'paused' not in resp.text() and 'LDAP settings saved.' in resp.text(), resp.text()[:300])
    pg.goto(BASE + '/admin_config.php')
    check('no pause warning after admin change', 'Paused:' not in pg.inner_text('#cfg-ldap-schedule'))

    # --------------------------------------------------- preview and run now
    pg.goto(BASE + '/admin_config.php')
    before = (setting('ldap_sched_last_run'), setting('ldap_sched_last_result'))
    text = press(pg, 'dry')
    check('preview without server: reported', 'not installed' in text or 'LDAP error' in text, text[:300])
    check('preview is not recorded', (setting('ldap_sched_last_run'), setting('ldap_sched_last_result')) == before)
    text = press(pg, 'run')
    check('run now without server: reported', 'not installed' in text or 'LDAP error' in text, text[:300])
    check('run recorded', int(setting('ldap_sched_last_run') or '0') > 0 and setting('ldap_sched_last_result') != before[1])
    last = json.loads(setting('ldap_sched_last_result') or '{}')
    check('run recorded as failed, started by hand', last.get('status') == 'error' and last.get('trigger') == 'web', last)
    card = pg.inner_text('#cfg-ldap-schedule')
    check('status: failed + started by hand', 'Failed' in card and 'started by hand' in card, card[-400:])
    status = pg.inner_text('#cfg-status')
    check('health check row', 'Scheduled LDAP import' in status, status[-500:])
    check('health check warns', pg.locator('#cfg-status tr', has_text='Scheduled LDAP import').locator('.health-warn').count() == 1)
    events = [r[0] for r in db("SELECT event_type FROM security_events WHERE event_type LIKE 'LDAP_SCHEDULE%'")]
    check('security log: saved + failed', 'LDAP_SCHEDULE_SAVED' in events and 'LDAP_SCHEDULE_FAILED' in events, events)

    # ----------------------------------------- blocked run, escaped details
    put('ldap_sched_last_result', json.dumps({'status': 'blocked', 'code': 'brake', 'detail': '',
        'counts': {'entries': 12, 'updated': 0, 'deactivated': 10}, 'brake': {'changes': 10, 'base': 12, 'limit': 30}, 'trigger': 'cron'}))
    pg.goto(BASE + '/admin_config.php')
    card = pg.inner_text('#cfg-ldap-schedule')
    check('blocked: badge and numbers', 'Blocked by the safety brake' in card and '10 of 12' in card and 'cron job' in card, card[-500:])
    check('blocked: "run anyway" offered', pg.locator('#cfg-ldap-schedule button[value=force]').count() == 1)
    put('ldap_sched_last_result', json.dumps({'status': 'error', 'code': 'exception', 'detail': '<img src=x id=pwn>',
        'counts': {}, 'brake': {}, 'trigger': 'cron'}))
    pg.goto(BASE + '/admin_config.php')
    check('error detail escaped', pg.locator('#pwn').count() == 0 and '<img src=x id=pwn>' in pg.inner_text('#cfg-ldap-schedule'))

    # ------------------------------------------------------ command line tool
    if os.path.isfile(SCRIPT):
        if AS_ROOT:
            code, out = cli('--help', as_root=True)
            check('cli: refuses root', code == 2 and 'root' in out, (code, out))
        code, out = cli('--help')
        check('cli: help', code == 0 and 'Usage' in out, out)
        put('ldap_sched_last_run', '9999999999')        # last run "in the future": not due
        code, out = cli()
        check('cli: not due', code == 0 and 'Not due yet.' in out, (code, out))
        code, out = cli('--quiet')
        check('cli: quiet prints nothing when not due', code == 0 and out.strip() == '', (code, out))
        code, out = cli('--now')
        check('cli: --now runs and fails without server', code in (1, 2) and 'Failed' in out, (code, out))
        last = json.loads(setting('ldap_sched_last_result') or '{}')
        check('cli: recorded as command line run', last.get('trigger') == 'cli', last)
        put('ldap_sched_enabled', '0')
        code, out = cli()
        check('cli: off = nothing to do', code == 0 and 'switched off' in out, (code, out))
        code, out = cli('--now')
        check('cli: --now when off = not possible', code == 2, (code, out))
        put('ldap_sched_enabled', '1')
    else:
        check('cli script present', False, SCRIPT)

    # ------------------------------------ deleting the LDAP configuration
    pg.goto(BASE + '/admin_ldap.php')
    resp = pg.request.post(BASE + '/admin_ldap.php', form={'action': 'reset_config', 'csrf_token': csrf(pg)})
    check('LDAP reset: schedule switched off', setting('ldap_sched_enabled') == '0', setting('ldap_sched_enabled'))

    pg.set_viewport_size({'width': 420, 'height': 900})
    pg.goto(BASE + '/admin_config.php#cfg-ldap-schedule')
    check('phone: no sideways scrolling', pg.evaluate('document.documentElement.scrollWidth <= window.innerWidth + 1'))
    shot(pg, 'ldap_schedule_phone')

    check('no console errors', not errors, errors[:5])
    check('no requests to other servers', not external, sorted(set(external))[:5])
    br.close()

finish()
