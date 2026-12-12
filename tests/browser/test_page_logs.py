"""System logs (admin_logs.php): administrators only, the numbers of the last 24
hours (security alerts include refused pages and rate limits), the four lists,
tabs (also after reloading and filtering), the number of rows, the API filter,
logged values stay text, a hostile value in the browser storage, phones."""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import *  # noqa: E402,F401,F403
from playwright.sync_api import sync_playwright  # noqa: E402

errors = []
external = []
XSS = '<img src=x onerror=alert(1)>'


def tile(pg, label):
    for t in pg.locator('.stat-card').all_inner_texts():
        if label.lower() in t.lower():
            return t
    return ''


def nums(text):
    """The numbers of a tile, without the "(24h)" of its label."""
    return [int(n) for n in re.findall(r'\d+', text.lower().replace('(24h)', '').replace('24 h', ''))]


def visible_panel(pg):
    for pid in ('tab-security', 'tab-email', 'tab-login', 'tab-api'):
        if pg.locator('#' + pid).is_visible():
            return pid
    return ''


def tab(pg, text):
    pg.locator('.tab-btn', has_text=text).click()
    pg.wait_for_timeout(150)


with sync_playwright() as p:
    br = launch(p)
    ctx = br.new_context(viewport={'width': 1400, 'height': 900}, locale='en-US')
    pg = ctx.new_page()
    watch(pg, errors, external)

    install(pg)
    add_user('tess.tech', 'technician')
    login(pg, 'tess.tech', USER_PW)
    pg.goto(BASE + '/admin_logs.php')
    check('technician: refused', 'admin_logs.php' not in pg.url, pg.url)
    login(pg)

    db("DELETE FROM security_events")
    db("DELETE FROM login_attempts")
    for kind, details in (('LOGIN_FAILED', 'User: x'), ('ACCOUNT_LOCKED', 'User: x'), ('UNAUTHORIZED_ACCESS', 'Technician requested admin page'),
                          ('RATE_LIMIT_EXCEEDED', 'Action: login'), ('LOGIN_SUCCESS', 'User: admin'), ('CONFIG_CHANGED', XSS)):
        db("INSERT INTO security_events (event_type, user_id, ip_address, details) VALUES (?, 1, '192.0.2.1', ?)", kind, details)
    db("INSERT INTO security_events (event_type, ip_address, details, created_at) VALUES ('LOGIN_FAILED', '192.0.2.1', 'old', datetime('now','-3 days'))")
    for ok in (0, 0, 1):
        db("INSERT INTO login_attempts (ip_address, username, successful, user_agent) VALUES ('192.0.2.2', ?, ?, ?)", 'who' + XSS, ok, 'Agent' + XSS)
    db("INSERT INTO mail_logs (recipient, status, message) VALUES ('ann@example.com', 'success', 'Sent')")
    db("INSERT INTO mail_logs (recipient, status, message) VALUES ('bob@example.com', 'error', ?)", 'SMTP' + XSS)
    for i in range(30):
        db("INSERT INTO api_request_log (token_label, method, endpoint, http_status, result, device_id, client, ip_address, duration_ms) "
           "VALUES ('Office', 'GET', '/signatures', ?, ?, 'PC-01', 'agent/1.0', '192.0.2.3', 12)", 401 if i % 10 == 0 else 200, 'token_unknown' if i % 10 == 0 else 'ok')

    pg.goto(BASE + '/admin_logs.php')
    check('phone layout: viewport set', pg.locator('meta[name=viewport]').count() == 1)
    check('tile: login failures', nums(tile(pg, 'Login Failures')) == [2], tile(pg, 'Login Failures'))
    check('tile: emails sent', nums(tile(pg, 'Emails Sent')) == [1], tile(pg, 'Emails Sent'))
    check('tile: API requests and errors', nums(tile(pg, 'API Requests')) == [30, 3], tile(pg, 'API Requests'))
    check('tile: security alerts count refused pages and limits', nums(tile(pg, 'Security Alerts')) == [4], tile(pg, 'Security Alerts'))

    sec = pg.inner_text('#tab-security')
    check('security events listed', 'UNAUTHORIZED_ACCESS' in sec and 'CONFIG_CHANGED' in sec and 'old' in sec)
    row = pg.locator('#tab-security tr', has_text='UNAUTHORIZED_ACCESS').first
    check('refused page marked as a problem', row.locator('.badge-danger, .badge-warning').count() == 1)
    check('logged values stay text', pg.locator('main img[src=x]').count() == 0 and XSS in sec)

    tab(pg, 'Email Logs')
    check('mail tab', visible_panel(pg) == 'tab-email' and 'bob@example.com' in pg.inner_text('#tab-email'))
    tab(pg, 'Login Attempts')
    check('login tab', visible_panel(pg) == 'tab-login' and 'Agent' + XSS in pg.inner_text('#tab-login'))
    tab(pg, 'API Requests')
    check('API tab', visible_panel(pg) == 'tab-api' and 'PC-01' in pg.inner_text('#tab-api'))
    pg.reload()
    pg.wait_for_timeout(300)
    check('tab kept after reload', visible_panel(pg) == 'tab-api', visible_panel(pg))

    with pg.expect_navigation():
        pg.locator('input[type=checkbox][name=api_errors]').click()
    pg.wait_for_timeout(300)
    requests_table = pg.locator('#tab-api table').last
    rows = requests_table.locator('tbody tr').all_inner_texts()
    check('only errors', len(rows) == 3 and all('401' in r for r in rows), rows[:4])
    check('filter keeps the API tab', visible_panel(pg) == 'tab-api')

    with pg.expect_navigation():
        pg.select_option('select[name=limit]', '10')
    pg.wait_for_timeout(300)
    check('limit kept with the filter', 'api_errors=1' in pg.url and 'limit=10' in pg.url, pg.url)
    with pg.expect_navigation():
        pg.locator('input[type=checkbox][name=api_errors]').click()
    pg.wait_for_timeout(300)
    check('10 rows', pg.locator('#tab-api table').last.locator('tbody tr').count() == 10)
    check('tabs: keyboard and screen readers', pg.locator('[role=tablist] [role=tab][aria-selected=true]').count() == 1)

    # A broken value from an older version in the browser storage must not break the page.
    pg.evaluate("localStorage.setItem('activeLogTab', \"x']\")")
    errors.clear()
    pg.goto(BASE + '/admin_logs.php')
    pg.wait_for_timeout(300)
    check('hostile stored tab: no script error', not errors, errors[:3])
    check('hostile stored tab: a list is shown', visible_panel(pg) != '')

    pg.set_viewport_size({'width': 420, 'height': 900})
    pg.goto(BASE + '/admin_logs.php')
    check('phone: no sideways scrolling', pg.evaluate('document.documentElement.scrollWidth <= window.innerWidth + 1'))

    check('no console errors', not errors, errors[:5])
    check('no requests to other servers', not external, sorted(set(external))[:5])
    br.close()

finish()
