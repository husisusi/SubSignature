# Tests

## Unit tests (tests/unit/)

Plain PHP, no Composer, no network. The suite uses its own temporary data directory
(database, secret key) and deletes it afterwards - `private_data/` is never touched.

```bash
php tests/run.php            # all tests
php tests/run.php sanitizer  # only tests whose name contains "sanitizer"
```

Exit code `0` = everything passed, `1` = something failed. Warnings and notices count as
failures; deprecation notices of newer PHP versions are listed but do not fail the run.

| File | Checks |
|------|--------|
| `unit/SignatureAddressesTest.php` | Email address rules (2.1.1): own address only (also case, no account address, staff, rule off), duplicate rule deactivate / only warn (never deletes, never the new one, clears `ldap_auto_off`), status counts, CSV preview notes and import (foreign rows refused, last row wins, staff replaces), LDAP preview notes, `key_only` updates, scheduled import review (brake counts new signatures and duplicates, ID-only updates do not count, returning entry with a taken address stays off, control characters removed from server texts). |
| `unit/SanitizerTest.php` | No scripts, event handlers, script URLs or dangerous CSS survive the template sanitiser; normal signature HTML stays untouched; data handed to page scripts cannot end its JSON block. |
| `unit/TemplateRulesTest.php` | "Hide when empty": text sections and `data-if-filled` / `data-if-empty`, escaping of values, values can never open or close a rule, no slowdown on hostile input. |
| `unit/ShippedTemplatesTest.php` | The shipped templates render without leftovers, hide empty lines, and their output stays byte-identical (golden hashes). |
| `unit/ValidationTest.php` | Signature fields, phone numbers, usernames, password policy, CSV formula injection, template names, path checks. |
| `unit/CryptoTest.php` | Encryption of stored secrets: round trip, random nonce, tampering detected, key file mode `0600`. |
| `unit/TranslationsTest.php` | All language files valid, `{placeholders}` kept, no markup in translations. |
| `unit/CsvImportTest.php` | Reading CSV files for the import: comma or semicolon, BOM, header case, quoted values, empty lines, row checks and numbers, row limit, files that cannot be used. |
| `unit/LdapImporterTest.php` | LDAP import with a stand-in directory: skipped entries, create / update / unchanged, target users, what an import writes (manual signatures untouched, unmapped fields kept, tags), settings checks, stored previews (owner, age, file mode). |
| `unit/LdapScheduleTest.php` | Scheduled LDAP import with a stand-in directory: settings checks (switching on only with a connection), due time, new entries only when allowed, entries without email ignored, manual signatures untouched, vanished entries deactivated (never deleted) and switched on again, decisions by hand kept, safety brake and its override, dry run, empty directory, scope of one target user, status and health check, administrator approval of the LDAP settings (fingerprint), the system-user check of the command line tools. |
| `unit/TemplateAdminTest.php` | Design helpers: template content checks, file names from labels, which file names count as library images, where images are used, upload limits and their messages. |
| `unit/ApiTokensTest.php` | API tokens: format, only the hash and a short prefix stored, input checks (label, expiry, known permissions only), states exactly as the API sees them, revoke and delete. |
| `unit/GmailServiceTest.php` | Gmail connector with a stand-in for Google: nothing sent while it is off (also preview and dry run), allowed domains only, only the two Google endpoints, key file checks and encrypted storage, original signature saved and put back, forgetting mailboxes. |
| `unit/SystemAdminTest.php` | System section: the own account is never changed in the user list, the last administrator remains, password policy, roles from the list only, signatures go with a deleted account, numbers, how serious a security event is, alert count, log lists, times. |
| `unit/AccountTest.php` | Account pages: only name and address change on the profile, unique addresses, password change (current password, policy, wrong tries limited per account), 72-byte limit of the password policy. |
| `unit/ParityTest.php` | The browser preview (`js/safe-html.js`) applies the rules exactly like the server. Needs Node.js, skipped otherwise. |

## Changed a shipped template on purpose?

Clients reinstall a signature whenever its HTML changes, so the shipped templates are
protected by golden hashes. After an intended change, `test_shipped_templates_output_unchanged`
fails and shows the new hash: copy it into `SHIPPED_TEMPLATE_HASHES` in
`unit/ShippedTemplatesTest.php` and mention the change in `CHANGELOG.md`.

## Adding a test

Add a function whose name starts with `test_` to one of the files in `unit/` (or a new
`unit/SomethingTest.php`). Use the helpers in `lib.php` (`assertSame`, `assertTrue`,
`assertContains`, ...).

## Browser tests (tests/browser/)

Playwright drives a real Chromium through the running application: every page in all three
roles, the menu, forms, imports, dialogs, the unsaved-changes warning and security checks.

```bash
pip install playwright==1.63.0        # once
python3 -m playwright install chromium # once - or use an installed Chrome:
export CHROME_PATH=/usr/bin/google-chrome

python3 tests/browser/run.py          # all suites (about one minute)
python3 tests/browser/run.py unsaved  # only suites whose file name contains "unsaved"
```

**The project folder is never touched.** Every suite gets its own copy of `public_html/` in a
temporary folder, its own empty data directory and its own PHP server on `127.0.0.1` (a free
port). A checksum of `public_html/` is taken before and after the run; if anything changed,
the run fails. Only fictional data (`example.com`) is used.

| Suite | Checks |
|-------|--------|
| `test_navigation.py` | Menu per role, current page and tabs on every page at 1400 / 900 / 420 px, no horizontal overflow, folding remembered, user menu, narrow sidebar, settings search, German and Arabic (right to left), phones, hostile values in localStorage, pages without JavaScript, admin pages refused when opened directly. |
| `test_functions.py` | Generator saves, All Signatures lists and switches off, template editor starts, every admin page shows its content, CSV preview and import, settings saved, test-mail dialog. |
| `test_unsaved.py` | Unsaved-changes warning: template editor (typing, leave / stay, template switch, Ctrl+S, failed save), settings and generator forms. |
| `test_page_all_signatures.py` | All Signatures: list and infinite scroll, every filter, selection and bulk actions, tags, activate / deactivate, edit dialog, sync details, signature viewer, sending by mail, deleting - as staff and as a normal user. |
| `test_page_generator.py` | Generator: defaults, live preview, optional fields, saving and refused saving, form copy in the tab (never shown to the next user), list with search and pages, preview and copy, deleting (own signatures only, also through `generate.php`), translated messages. |
| `test_page_csv_import.py` | CSV import: preview (delimiters, BOM, optional columns, row errors, limits, file checks), import with user, template and tag, result page (a reload never imports twice), cancel and clear, sample file and format guide - as staff and as a normal user. |
| `test_page_ldap_import.py` | LDAP import: access, saving the settings (password encrypted, never shown, not carried to another server), directory-type and port helpers, preview counts, selection, filter, sorting, target and template, import with a tag, expired and foreign previews, cancel, deleting the configuration. Works without an LDAP server. |
| `test_page_ldap_schedule.py` | Scheduled LDAP import: administrators only, switching on only with a stored connection, saving and refusing wrong values, preview / run now / run anyway, status of the last run (escaped), health check row, note and link on the LDAP page, settings search, CSRF, a technician changing the LDAP settings pauses the schedule until an administrator approves, LDAP reset switches it off, the command line script (refuses root, `--help`, not due, `--quiet`, `--now`, off, not approved), phones. Works without an LDAP server. |
| `test_page_export.py` | Export: own data for users, any user for staff, CSV (columns, BOM, formula protection, active flag), ZIP, preview and empty state, GET only. |
| `test_page_templates.py` | Templates overview: default first, usage, set default, rename (signatures and LDAP setting follow), delete (never the default), HTML import (active content removed, PHP refused, never overwritten), sandboxed preview, template source, ZIP backup, access. |
| `test_page_template_editor.py` | Template editor: what is loaded, live preview with and without optional values, hostile markup never runs, template check and "Add rule", "hide when empty" tools, placeholders, clear / reset, create and save (sanitised, duplicates / PHP / size / paths refused), mail wrapper, dark theme. |
| `test_page_images.py` | Images: list, upload (safe names, never overwritten, real image types only, size limit), full-size view, file names that try to break out of the page, delete (only images), access. |
| `test_page_addresses.py` | Email address rules in the browser: settings defaults and finder, generator for users (read-only own address, foreign address refused by the server, no account address), duplicate message and deactivation, only-warn setting, switching on / bulk switching on (refused for foreign addresses, newest wins), technicians with any address, editing to an address in use, filters *Duplicate addresses* / *Another person's address*, system status rows, rule switched off and logged, CSV preview notes and result. |
| `test_page_api_tokens.py` | API tokens: access, create (shown once, only the hash stored, permissions, expiry), wrong input, CSRF, labels stay text, active / expired / revoked, revoke and delete (with warnings), copy button, whole table visible, small screens, translated list. |
| `test_page_gmail.py` | Gmail connector without contacting Google: access (administrators only), status, settings (domains, public address, switching on only with key and domain), key file checks (stored encrypted, never shown), the server refusing test / sync / restore while off, local preview, managed mailboxes (restore only with a saved original, forget), busy buttons, CSRF, deleting the key. |
| `test_page_users.py` | Users: administrators only, number tiles (icons never cover the numbers), own account, imported accounts, names stay text, new password (policy, lock lifted, never the own one), role, (de)activate, delete with the signatures, CSRF, dialogs, German, phones. |
| `test_page_register.py` | Registration: only when switched on, password helpers, browser and server checks, duplicates in any capitals, public sign-ups never choose role or status, redirect after success, attempt limit, signed-in visitors, *Create user* for administrators (role, status), CSRF, German. |
| `test_page_config.py` | System Configuration: administrators only, every group of settings with its checks (wrong values keep the stored ones), SMTP password (encrypted, never shown, kept, removed), authentication switch, test mail dialog (no mail server contacted), system status warning, CSRF, phones. |
| `test_page_logs.py` | System Logs: administrators only, numbers of the last 24 hours, the four lists, tabs (reload, filter, keyboard), number of rows, API filter, logged values stay text, a hostile stored value, phones. |
| `test_page_account.py` | Account: own profile (saved, names stay text, wrong or taken addresses, only name and address), nobody else's profile, administrators editing another account, password change (browser and server checks, 72 bytes, other sessions end, this one stays, attempt limit, CSRF), About (server details for administrators only, no referrer), phones. |
| `test_page_login.py` | Installer (system check, checks, CSRF, first administrator, locked afterwards), logout, login (same answer for wrong and unknown names, deactivated accounts, CSRF, new session id, limits per account and address, redirect after a failed try, labels and password button, sign-up link only when allowed), phones. |
| `test_security.py` | Security headers on every page, strict script policy and no inline code on the rebuilt pages, CSRF (missing or wrong token refused, nothing changed), script in user data stays text (also `</script>` in data blocks), include files not callable, rights checked on the server, sign-out ends the session. |

Every suite also fails on JavaScript errors in the browser console, on PHP warnings in the
server log and on **any request to another server** (SubSignature never loads anything from
outside). The test browser runs with its own background services (updates, sync) switched off. `T_VERBOSE=1` lists every single check; `T_RETRIES=1` runs a failed suite once more
(used on GitHub, where runners are shared and sometimes slow - a pass on the retry is reported).

## On GitHub

`.github/workflows/tests.yml` runs on every push and pull request: PHP syntax check, the unit
tests on PHP 8.0, 8.2, 8.4 and 8.5, the translation check, a JavaScript syntax check,
`go vet` / `go test` for the desktop agent, and - once the unit tests have passed - the browser
tests (with the Chrome that is installed on GitHub's runners). The workflow can only read the
repository and gets no secrets.
