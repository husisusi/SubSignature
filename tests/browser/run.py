#!/usr/bin/env python3
"""Browser tests for SubSignature (Playwright + Chromium).

  python3 tests/browser/run.py              all suites
  python3 tests/browser/run.py unsaved      only suites whose file name contains "unsaved"

Each suite gets its own copy of public_html/ in a temporary folder, its own empty
data directory and its own PHP built-in server on 127.0.0.1. The project folder
itself is never served and never written to: a checksum of public_html/ is taken
before and after the run, and the run fails if anything changed.

Needs: php (with sqlite3), python3 with the "playwright" package, and Chromium
(set CHROME_PATH to use an installed Chrome, otherwise "playwright install chromium").
T_RETRIES=1 runs a failed suite once more; T_VERBOSE=1 lists every check.
"""
import glob
import hashlib
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
# T_PUBLIC: test another copy of the application (e.g. an older version for comparison).
PUBLIC = os.environ.get('T_PUBLIC') or os.path.join(ROOT, 'public_html')


def tree_hash(path):
    """Checksum of every file below path (names and contents)."""
    h = hashlib.sha256()
    for dirpath, dirnames, filenames in os.walk(path):
        dirnames.sort()
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            h.update(os.path.relpath(full, path).encode())
            with open(full, 'rb') as f:
                h.update(hashlib.sha256(f.read()).digest())
    return h.hexdigest()


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def wait_for_port(port, timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        with socket.socket() as s:
            if s.connect_ex(('127.0.0.1', port)) == 0:
                return True
        time.sleep(0.1)
    return False


def run_suite(path, out_root):
    name = os.path.splitext(os.path.basename(path))[0]
    work = tempfile.mkdtemp(prefix='subsig-browser-')
    app = os.path.join(work, 'public_html')
    data = os.path.join(work, 'data')
    out = os.path.join(out_root, name)
    shutil.copytree(PUBLIC, app)
    os.makedirs(data, mode=0o700)
    port = free_port()
    env = dict(os.environ, SUBSIG_DATA_DIR=data)
    log = open(os.path.join(work, 'php-server.log'), 'w')
    server = subprocess.Popen(['php', '-S', '127.0.0.1:%d' % port, '-t', app], env=env,
                              stdout=log, stderr=subprocess.STDOUT, cwd=work)
    started = time.time()
    try:
        if not wait_for_port(port):
            print('  FAIL  %s: PHP server did not start' % name)
            return False
        suite_env = dict(os.environ, T_BASE='http://127.0.0.1:%d' % port, T_DATA=data, T_APP=app, T_OUT=out)
        result = subprocess.run([sys.executable, path], env=suite_env, cwd=HERE, timeout=1200,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        output = result.stdout.strip()
        passed = result.returncode == 0
        # PHP warnings / fatal errors in the server log count as failures.
        log.flush()
        with open(os.path.join(work, 'php-server.log'), errors='replace') as f:
            php_problems = [line.strip() for line in f
                            if any(w in line for w in ('PHP Warning', 'PHP Fatal', 'PHP Notice', 'PHP Parse'))]
        if php_problems:
            passed = False
            output += '\nPHP server log:\n  ' + '\n  '.join(php_problems[:20])
        print('  %s  %s (%.0f s)' % ('ok  ' if passed else 'FAIL', name, time.time() - started))
        if output and (not passed or os.environ.get('T_VERBOSE')):
            print('        ' + output.replace('\n', '\n        '))
        return passed
    except subprocess.TimeoutExpired:
        print('  FAIL  %s: timeout' % name)
        return False
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
        log.close()
        shutil.rmtree(work, ignore_errors=True)


def main():
    flt = sys.argv[1].lower() if len(sys.argv) > 1 else ''
    suites = sorted(p for p in glob.glob(os.path.join(HERE, 'test_*.py')) if flt in os.path.basename(p).lower())
    if not suites:
        print('No browser test suites found.')
        return 1
    try:
        import playwright  # noqa: F401
    except ImportError:
        print('The Python package "playwright" is missing: pip install playwright')
        return 1
    if shutil.which('php') is None:
        print('php is not installed.')
        return 1

    out_root = os.environ.get('T_OUT_ROOT') or os.path.join(tempfile.gettempdir(), 'subsig-browser-out')
    # T_RETRIES=1 (used on GitHub): a failed suite runs once more on a fresh copy, so a
    # slow shared runner does not raise a false alarm. A pass on the second try is
    # reported, so real flakiness stays visible.
    retries = int(os.environ.get('T_RETRIES', '0') or 0)
    before = tree_hash(PUBLIC)
    results = []
    for suite in suites:
        passed = run_suite(suite, out_root)
        attempt = 0
        while not passed and attempt < retries:
            attempt += 1
            print('        retry %d of %d' % (attempt, retries))
            passed = run_suite(suite, out_root)
            if passed:
                print('        passed on retry - please keep an eye on this suite')
        results.append(passed)
    after = tree_hash(PUBLIC)

    ok = all(results)
    if before != after:
        print('  FAIL  the tests changed files in public_html/ - they must only work on copies')
        ok = False
    print('\n%d suites, %d passed, %d failed' % (len(results), results.count(True), results.count(False)))
    print('Screenshots: ' + out_root)
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
