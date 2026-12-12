"""Shared helpers for the browser tests (tests/browser/test_*.py).

Every suite is started by tests/browser/run.py with:
  T_BASE   URL of a fresh SubSignature copy served by PHP's built-in server
  T_DATA   its data directory (database, secret key) - created empty for this suite
  T_APP    the copied public_html/ the server serves (never the project itself)
  T_OUT    a directory for screenshots
Nothing here touches the project folder.
"""
import os
import sqlite3
import subprocess
import sys

BASE = os.environ.get('T_BASE', 'http://127.0.0.1:8150')
DATA = os.environ.get('T_DATA', '')
APP = os.environ.get('T_APP', '')
OUT = os.environ.get('T_OUT', '/tmp/subsig-browser-out')
DB = os.path.join(DATA, 'signatures.db')

ADMIN_PW = 'Admin-Passw0rd!x'
USER_PW = 'User-Passw0rd!x'

_ok = True
_count = 0


def check(name, cond, extra=''):
    """Records one check; prints PASS/FAIL like the PHP suite prints ok/FAIL."""
    global _ok, _count
    _count += 1
    if cond:
        if os.environ.get('T_VERBOSE'):
            print('PASS', name)
    else:
        print('FAIL', name, extra)
        _ok = False


def finish():
    print('%d checks, %s' % (_count, 'all passed' if _ok else 'FAILURES'))
    sys.exit(0 if _ok else 1)


def db(sql, *args):
    con = sqlite3.connect(DB)
    try:
        cur = con.execute(sql, args)
        rows = cur.fetchall()
        con.commit()
        return rows
    finally:
        con.close()


def launch(p):
    """Chromium: the system Chrome when CHROME_PATH is set, else Playwright's own."""
    # The browser's own background services (updates, sync, ...) are switched
    # off; requests of the pages themselves are checked by watch().
    quiet = ['--disable-background-networking', '--disable-component-update', '--disable-sync',
             '--no-first-run', '--no-default-browser-check', '--password-store=basic',
             '--disable-features=PasswordLeakDetection,AutofillServerCommunication,OptimizationHints,Translate']
    path = os.environ.get('CHROME_PATH', '')
    if path:
        return p.chromium.launch(executable_path=path, args=['--no-sandbox'] + quiet)
    return p.chromium.launch(args=quiet)


def watch(page, errors, external):
    """Collects console errors and every request that leaves the test server."""
    page.on('console', lambda m: errors.append((page.url, m.text)) if m.type == 'error' else None)
    page.on('pageerror', lambda e: errors.append((page.url, str(e))))

    def on_request(req):
        url = req.url
        if not (url.startswith(BASE) or url.startswith('data:') or url.startswith('blob:') or url.startswith('about:')):
            external.append(url)
    page.on('request', on_request)


def install(pg, user='admin', pw=ADMIN_PW):
    pg.goto(BASE + '/install.php')
    if pg.locator('input[name=confirm_password]').count():
        pg.fill('input[name=username]', user)
        pg.fill('input[name=email]', 'admin@example.com')
        pg.fill('input[name=password]', pw)
        pg.fill('input[name=confirm_password]', pw)
        pg.locator('button[type=submit]').first.click()
        pg.wait_for_load_state()


def login(pg, user='admin', pw=ADMIN_PW):
    pg.context.clear_cookies()
    pg.goto(BASE + '/index.php')
    pg.fill('input[name=username]', user)
    pg.fill('input[name=password]', pw)
    pg.locator('button[type=submit]').first.click()
    pg.wait_for_load_state()


def add_user(name, role='user', pw=USER_PW):
    """Creates a user directly in the test database (fictional data only)."""
    h = subprocess.check_output(['php', '-r', 'echo password_hash($argv[1], PASSWORD_DEFAULT);', pw]).decode()
    db("INSERT INTO users (username,password_hash,email,role,is_active) VALUES (?,?,?,?,1)",
       name, h, name + '@example.com', role)
    return db("SELECT id FROM users WHERE username=?", name)[0][0]


def shot(pg, name):
    os.makedirs(OUT, exist_ok=True)
    pg.screenshot(path=os.path.join(OUT, name + '.png'))
