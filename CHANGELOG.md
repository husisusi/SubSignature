# Changelog

## 2.1.1

Security release with **email address rules**, plus a review of the scheduled LDAP import. The
database is upgraded automatically (schema 12, one index); replace the files and keep
`private_data/`. The API is unchanged; desktop agent and HCL Domino agent (0.5.3 / 0.6.0) keep
working.

**Behaviour change (on by default):** users (role *User*) can only use the email address of their
own account in signatures and can no longer change their account address themselves. Administrators
can switch this off under *System -> Settings -> Company -> Email addresses in signatures*.

### Security
- **Fixed: a user could put a signature on another person's mailbox.** Since 2.0 a user could create a signature with any address (e.g. a manager's). The Gmail connector and the HCL Domino agent install the newest active signature per address, so that signature - with its links - ended up in the other person's mailbox. Now users may only use the address of their own account: in the generator (read-only field), when editing, when switching a signature on (also in bulk) and in their own CSV import. Technicians and administrators may use any address. While the rule is on, users cannot change their account address in *My Profile* - otherwise they could take over another address that way (also for the LDAP target *Automatically by email address*).
- Existing data is not changed: the new filters *Another person's address* and *Duplicate addresses* in All Signatures and two new rows in the system status show what to check.
- Scheduled LDAP import: error texts from the directory server are cleaned of control characters (terminal escape sequences) before they are stored, logged or printed by `tools/ldap_sync.php`.
- New audit events: `SIGNATURE_DUPLICATES_DEACTIVATED`, `ADDRESS_RULES_CHANGED`.

### Added
- **Duplicate email addresses:** when a signature becomes active with an address that other active signatures already use - created in the generator, imported by CSV, LDAP or the scheduled LDAP import, edited to a new address or switched on - SubSignature warns and **deactivates the older ones** (never deletes them). Only the newest stays active, which is exactly what the agents and the Gmail connector expect. Setting: *Deactivate older signatures* (default) or *Only warn* (for people who keep several signatures per address on purpose).
- CSV and LDAP import **previews** show rows whose address is already in use (and addresses that appear twice in a CSV file - the last row stays active); results and messages say how many older signatures were deactivated.
- All Signatures: status filters **Duplicate addresses** and (administrators, technicians) **Another person's address**, with counts.
- System status: rows *Duplicate email addresses* and *Signatures with another person's address*.
- Translations: 29 new texts in all 18 languages.

### Fixed (scheduled LDAP import review)
- The safety brake ignored **new** signatures: a wrong filter that matched many extra entries (e.g. contacts) with a fixed target user could create thousands of signatures. New signatures and duplicate deactivations now count too.
- The first run after an upgrade from very old imports (signatures without a directory ID) could be blocked by the brake because adding the ID counted as a change. It no longer counts.
- A returning entry whose address is meanwhile used by another active signature is no longer switched on again (it would have created a duplicate); the run reports it.
- Signatures with an empty `is_active` value (old databases) are treated as active everywhere in the scheduled run, like in the rest of the application.

### Changed
- Activating or editing a signature in All Signatures, saving in the generator and the CSV import write the signature and the duplicate rule in one transaction.

## 2.1.0

New feature: the **scheduled LDAP import**. The directory is imported automatically by a cron job,
with the connection and attribute mapping of the LDAP Import page. The database is upgraded
automatically (schema 11, one new column); replace the files - **including the `tools/` folder** -
and keep `private_data/`. The API and all agents (desktop, HCL Notes/Domino) are unchanged.

### Added
- **Scheduled LDAP import** under *System -> Settings* (administrators): switch on / off, interval (every hour, every 6 / 12 hours, daily, weekly), target user or *Automatically by email address*, template for new signatures.
- Option **Import new directory entries automatically**: on = new people get a signature; off = only signatures that were already imported are updated.
- Entries **without an email address are ignored** (counted in the result, never imported).
- Option **Deactivate signatures of entries that left the directory** (off by default): such signatures are switched off - never deleted - and switched on again when the entry comes back. Signatures switched off by hand stay off.
- **Safety brake** (off / 10 / 20 / 30 / 50 %, default 20 %): if one run would update or deactivate more than this share of the existing directory signatures - for example after a wrong filter - nothing is written and the run is reported as blocked. *Run anyway* (or `--ignore-brake`) overrides it once.
- **Status of the last run** on the Settings page (time, cron / command line / by hand, numbers), *Preview (writes nothing)* and *Run now* buttons, and a new row in the **system status** that warns when a run failed, was blocked or did not happen for a long time (cron job missing).
- Command line script **`tools/ldap_sync.php`** for cron: runs only when switched on and due; `--now`, `--dry-run`, `--ignore-brake`, `--quiet` (prints only when something went wrong); exit codes for monitoring.
- The LDAP page shows whether the scheduled import is on (administrators get a link to its settings); the settings search finds it.
- Translations: 58 new texts in all 18 languages.

### Changed
- Activating or deactivating a signature by hand in *All Signatures* is remembered as a decision by hand: the scheduled import never switches such a signature back on.
- Deleting the LDAP configuration also switches the scheduled import off.
- Internal: the LDAP importer writes through `writeEvaluated()`, so the interactive import and the scheduled one share exactly the same code (behaviour of the interactive import unchanged).

### Security
- Only administrators can switch the schedule on or start it by hand; technicians keep the interactive import.
- **Administrator approval of the LDAP settings:** technicians may edit the LDAP settings, but the schedule only follows settings an administrator approved (a fingerprint of server, bind account, base DN, filter and attribute mapping - not the password). A later change by a technician **pauses** the schedule (`LDAP_SCHEDULE_PAUSED`): no run writes anything until an administrator checks the settings and saves the schedule again. The Settings page and the system status show the pause; previews (which write nothing) still work.
- *Run anyway* (overriding the safety brake) is accepted by the server only after a run that the brake actually stopped.
- The command line tools (`tools/ldap_sync.php` and `tools/gmail_sync.php`) **refuse to run as root** or as a user that does not own the database - files created as root would lock the web server out. Setup errors now end the tools with exit code 2 instead of 0, so cron and monitoring notice them.
- A run changes only signatures that came from the directory, never manual or CSV signatures and never user accounts. One database transaction per run, one run at a time (file lock); an empty or cut-off directory result never deactivates anything.
- Every run is written to the audit log (`LDAP_SCHEDULE_RUN`, `LDAP_SCHEDULE_BLOCKED`, `LDAP_SCHEDULE_FAILED`, settings: `LDAP_SCHEDULE_SAVED`), including whether the safety brake was overridden.
- New tests: unit tests `LdapScheduleTest.php` (10 tests, stand-in directory: also the approval fingerprint, the system-user check and that previews are never recorded), browser suite `test_page_ldap_schedule.py` (also a technician changing the settings, and the command line script). Both work without an LDAP server.

## 2.0.7

Cleanup round after the section rebuild: the **login page** and the **installer** are rebuilt as well,
so now every page of SubSignature runs without inline script. No database change and no file was
removed - replace the files and keep `private_data/`.

### Changed
- **Login** and **installation** rebuilt internally: no inline script or style block any more. Styles in `css/auth.css`, the sign-in button in `js/login.js`, show / hide of the password through the shared `js/password-tools.js`.
- Login: a failed sign-in answers with a redirect, so reloading the page never sends the password again (the user name stays filled in); the fields have labels for screen readers; the show / hide button has a name and works with the keyboard; the "failed attempts" note fades out without script.
- Installer: the "already installed" answer is a normal, translated page instead of a bare text; the success page continues on its own and has a *Continue* link; password rules are listed in one sentence like everywhere else; every field has a label.
- Translations: 25 texts that no page used any more were removed from all 18 language files.
- CSS: a few rules that no page used any more were removed.

### Security
- Login and installer run under a Content-Security-Policy **without `'unsafe-inline'` for scripts** (they had inline `onclick` handlers and scripts). The installer stays locked for good once an administrator exists; the security suite checks that it answers 403.
- New browser suite `test_page_login.py`: installer (system check, its checks, CSRF, first administrator, locked afterwards, no second administrator), logout, login (same answer for wrong and unknown names, deactivated accounts, CSRF, a new session id after signing in, limits per account and per address, sign-up link only when allowed).

## 2.0.6

Last section of the professional rebuild: **Account** (My Profile, Change Password, About). With this
version every page of the menu runs without inline script. No database change - replace the files
and keep `private_data/`.

### Changed
- **My Profile**, **Change Password** and **About** rebuilt internally: no inline script or style block any more. The rules live in `includes/account.php`, styles in `css/account.css`; the password helpers (show / hide, strength, both entries the same) are the shared `js/password-tools.js` of the registration, their styles moved to `style.css`.
- Profile and Change Password answer with a redirect - reloading never sends the form again; an administrator editing another account stays on that account after saving.
- Change Password: the show / hide buttons work with the keyboard; the fields tell password managers which is the current and which the new password; both entries are compared before sending; the page says that other open sessions are signed out (as they always were).
- Profile: dates in one format, "never" translated.
- README screenshots updated.
- About: the release date comes with the version (it said "Nov 2026"); the credits also name Ace and PHPMailer.

### Fixed
- Passwords longer than **72 bytes** were accepted, but the storage method (bcrypt) only uses the first 72 bytes - everything after them gave no extra protection. New passwords are now limited to 72 bytes with a clear message (letters with accents or from other scripts count as two or more). Existing longer passwords keep working.

### Security
- All three pages run under a Content-Security-Policy **without `'unsafe-inline'` for scripts** (Change Password had inline `onclick` / `oninput` handlers).
- About: PHP version and server API are shown to administrators only. The link to the source code no longer sends the address of your installation along (`rel="noreferrer"`).
- New tests: browser suite `test_page_account.py` (own profile, nobody else's, administrators, password change with other sessions ending, attempt limit, About), unit tests `AccountTest.php` (profile rules, password change, 72-byte limit).

## 2.0.5

Fifth section of the professional rebuild: **System** (Users, Create user / registration, System
Configuration, System Logs). Every step is covered by automated tests.
No database change - replace the files and keep `private_data/`.

### Changed
- **Users**, **Registration**, **System Configuration** and **System Logs** rebuilt internally: no inline script or style block any more. Behaviour lives in `js/users.js`, `js/password-tools.js` (show / hide, strength, both entries the same - ready for the account pages), `js/config.js`, `js/logs.js`; styles in `css/system.css`; the rules of the user list and the logs in `includes/system_admin.php`. Dialogs share `css/dialogs.css` with the Design section; switches, settings cards and form fields shared with the LDAP settings moved to `style.css`.
- Users: the number tiles no longer cover their numbers with the icons (all five fit in one row); the own account and "never" are translated; dates in one format; deleting a user names the user and how many signatures are deleted with the account.
- Users and Settings: the dialogs close with *Escape*, a click outside or the close button, and the focus returns to the button.
- Registration and *Create user*: a successful sign-up answers with a redirect (reloading never sends the form again); the show / hide buttons work with the keyboard; the strength hint is translated and never says "good" for a password the server would refuse; too many attempts show a normal page instead of a bare text.
- Settings: the test mail is sent to your own address by default and is written in your language; the SMTP password shows whether one is stored and can be **removed**; a wrong value (e.g. a port of 70000) keeps the stored value instead of resetting it; every field has a label for screen readers.
- Settings: the system status warns when the mail server login is sent **without encryption**.
- System Logs: the open list is part of the address, so it stays open after filtering, changing the number of rows and reloading, and every list also opens without JavaScript; tabs work with the arrow keys and screen readers; works on phones (the page had no mobile layout setting).
- README screenshots updated (new number tiles on the Users page).
- System Logs: *Security alerts (24h)* also counts refused pages (a technician opening an administrator page) and rate limits, and those rows are marked in red / yellow like failed logins.

### Fixed
- Users: an administrator could set **their own password** through the user list without the current one (the button was hidden, the server accepted it). The own password is changed on the password page only.
- System Logs: an old value in the browser storage could stop the tabs with a script error.

### Security
- All four pages run under a Content-Security-Policy **without `'unsafe-inline'` for scripts** (they had inline `onclick` / `onchange` / `oninput` handlers).
- The new password field in the user list is never handed to the browser's spell checker (some send text to online services).
- New tests: browser suites `test_page_users.py`, `test_page_register.py`, `test_page_config.py`, `test_page_logs.py`; unit tests `SystemAdminTest.php` (own account, last administrator, password policy, roles, signatures removed with an account, security levels and alert count, log lists). The role names moved from `config.php` to `helpers.php`, so the command-line tools and tests use the same whitelist.

## 2.0.4

Fourth section of the professional rebuild: **Distribution** (API tokens, Gmail connector).
Every step is covered by automated tests; Google is never contacted by any test.
No database change - replace the files and keep `private_data/`. The API (`api/v1/`) and the
agents are unchanged: existing tokens keep working.

### Changed
- **API Tokens** and **Gmail** rebuilt internally: no inline script or style block any more. Behaviour lives in `js/api-tokens.js` and `js/gmail.js`, styles in `css/distribution.css`, the token logic in `includes/api_tokens.php`. Form fields and small layout helpers shared by several sections moved to `style.css`; the upload helpers to `includes/uploads.php`.
- API Tokens: a **Copy token** button next to the new token (it is still shown only once). If the browser does not allow copying, the token is selected so it can be copied by hand.
- API Tokens: the list shows dates on one line (full time with *UTC* when pointing at a date), so all buttons fit; deleting an active token warns that agents lose access immediately.
- API Tokens: the create form works on small screens (label and expiry were squeezed to a few pixels).
- Gmail: the key comes before the settings (the order of the setup steps); the preview and the report share one table layout.
- Gmail: *Test connection* and *Synchronise now* show that they are working and cannot be pressed twice.
- Gmail: a key file above the size limit says *File is too large* with the limit; an upload larger than the server accepts is explained instead of ending in a security error.

### Fixed
- API Tokens: the word *never* in the expiry column was not translated.
- Gmail: *Forget* reported success for an address that was not managed at all.
- API Tokens: a manipulated form with nested permission values caused a PHP warning; such values are ignored.

### Security
- Both pages run under a Content-Security-Policy **without `'unsafe-inline'` for scripts** (the Gmail page had an inline `onsubmit` handler).
- New unit tests with a stand-in for Google (`GmailServiceTest.php`) prove the connector rules: nothing is sent while it is off - the server refuses test, synchronisation and restore by itself, not only the buttons; a preview or dry run sends nothing; only allowed domains are touched; only the two fixed Google addresses are used; the key file is checked and stored encrypted; the original Gmail signature is saved before the first change and can be put back.
- New unit tests for the tokens (`ApiTokensTest.php`): only the hash and a short prefix are stored, the list never carries the hash, the states match the rules of the API.
- `includes/GmailService.php` and the new include files answer 404 when called directly.
- The browser tests start Chrome with its own background services (updates, sync) switched off; the pages themselves are checked to load nothing from other servers, as before.
- New browser suites `test_page_api_tokens.py` and `test_page_gmail.py`; the security suite checks the strict policy on both pages.

## 2.0.3

Third section of the professional rebuild: **Design** (templates overview, template editor, backup,
images). Every step is covered by automated tests.
No database change - replace the files and keep `private_data/`.

### Changed
- **Cards are white again** (dark mode: a shade lighter than the page), as the stylesheet always intended: an invalid value in `style.css` made every card as grey as the page. Affects all pages; the README screenshots are updated.
- **Templates**, **Template Editor**, **Backup** and **Images** rebuilt internally: no inline script or style block any more. Behaviour lives in `js/template-editor.js`, `js/dialogs.js` (shared dialogs: close button, click outside, *Escape*), `js/upload-area.js`, `js/images.js`, `js/backup.js`; styles in `css/design.css`; the shared checks in `includes/template_admin.php`, so the editor and the HTML import apply exactly the same rules.
- Images: under each file name the page shows which templates use the image, and deleting a used image names them in the question.
- Images and HTML import: a file above the upload limit of the server says *File is too large* with the real limit, and an upload larger than the server accepts in total is explained instead of ending in a security error.
- Images: the list no longer needs `GLOB_BRACE` (not available on every system, e.g. Alpine Linux); the *Open Folder* button was removed (the folder listing is blocked by the shipped `.htaccess`).
- Images: uploading answers with a redirect, so reloading the page never sends the files again.
- Templates: the usage numbers come from one query instead of one per template.
- Backup: problems are shown on the page instead of a bare error text.
- Sample data of the editor preview and the template preview use `example.com`.
- Imported template files get readable names (`Brand New.html` -> `signature_brand_new.html`).

### Fixed
- **Images: a file name containing a quote could run script code** when the picture was opened (the name was written into an `onclick` handler). File names are now only data. Uploads always had safe names - such a file could only come from outside SubSignature (for example FTP).
- Templates: *Cancel* in the rename row did not close it.

### Security
- All four pages run under a Content-Security-Policy **without `'unsafe-inline'` for scripts**. The template editor still allows `'unsafe-eval'` (needed by the bundled code editor), but no inline scripts - event handlers in HTML pasted into the editor are blocked by the browser.
- New tests: browser suites `test_page_templates.py`, `test_page_template_editor.py`, `test_page_images.py`; unit tests `TemplateAdminTest.php`; the security suite checks the strict policy on these pages.

## 2.0.2

Second section of the professional rebuild: **Import & Export** (CSV import, LDAP import, export).
Look and functions stay the same; every step is covered by automated tests.
No database change - replace the files and keep `private_data/`.

### Changed
- **CSV import**, its result page, **LDAP import** and **Export** rebuilt internally: no inline script or style block any more. Behaviour lives in `js/csv-import.js`, `js/ldap-import.js`, `js/export.js` and `js/tag-picker.js`, styles in `css/transfer.css`; reading and importing CSV files in `includes/csv_import.php`.
- CSV import: the import runs when *Confirm & Import* is clicked and the result page only shows it - reloading the result page shows the same summary and never imports again. A new upload replaces the previous preview, and a reload of the preview never sends the file again.
- CSV import: *Download Sample CSV* is a normal download of `sample_signatures.csv` (now with the columns `mobile` and `custom` and fictional addresses).
- LDAP import: the error messages of the settings form are translated; the arrow of the sorted column is highlighted (before, all arrows looked active); the statements of an import are prepared once.
- Export: the page reads only the count and the five newest signatures instead of all of them; an unknown user shows a message instead of an empty page.
- Secondary buttons (white with a border) and the `hidden` attribute now work the same on every page.

### Fixed
- **CSV import used the user from the confirming request, not the one checked in the preview.** The import now always writes for the user, template and tag of the preview.
- CSV import: a file above the server's upload limit was reported as *No file selected or upload failed* instead of *File too large*.
- LDAP import: opening the preview link of another administrator deleted that administrator's preview.
- Export: the empty name of a user without a full name showed an empty heading and an empty file name part.

### Security
- All four pages run under a Content-Security-Policy **without `'unsafe-inline'` for scripts**; the security test suite checks this.
- **Export answers GET only.** Before, an unused POST path exported without a CSRF token (the data could not be read by another site, but the request was not protected).
- CSV import: every change (preview, import, cancel, clear) is POST with CSRF; *Clear* was a GET link before.
- LDAP previews: stored by `LdapPreviewStore` (random 32-hex token, file mode `0600`, owner and age checked, expired files removed); a request for another administrator's preview no longer touches it.
- New tests: browser suites `test_page_csv_import.py`, `test_page_ldap_import.py`, `test_page_export.py`; unit tests for CSV reading and for the LDAP import logic with a stand-in directory (no LDAP server needed).

## 2.0.1

Professional rebuild of the code, section by section. Look and functions stay the same; every
step is covered by automated tests. First section: **All Signatures** and **Generator**.
No database change - replace the files and keep `private_data/`.

### Changed
- **All Signatures** and **Generator** rebuilt internally: the pages no longer contain any inline script or style block. Behaviour lives in `js/all-signatures.js` and `js/generator.js`, styles in `css/signatures.css` (shared) and `css/generator.css`, the building blocks of the list in `includes/signature_list.php`.
- Secondary buttons on both pages (*Cancel*, *Close*, *Copy signature*, *Copy HTML Code*, *Reset filters*, the bulk actions) now look the same everywhere: white with a border.
- Edit dialog: *Escape* closes it and the cursor starts in the name field. The preview dialog of the generator closes with *Escape*, too.
- Generator: deleting a signature shows a confirmation; a page number past the end shows the last page; the page links have labels for screen readers.
- `generate.php` only forwards to `generator.php` now (kept so pages opened before an update keep working).

### Fixed
- **Generator: typed values could be seen by the next person in the same browser tab.** The copy of the form kept in the tab is now stored per account and removed on sign-out; the copy of older versions is removed.
- Generator: *No signatures generated yet.* and *No results found.* were always shown in English.
- Generator: the keyboard focus no longer stops on hidden text fields in *My Signatures*.
- All Signatures, preview: an inactive signature showed its normal sync status instead of *Inactive - not synced* (the list itself was right).

### Security
- Both pages run under a Content-Security-Policy **without `'unsafe-inline'` for scripts** - even an injected script tag would not run there. Data for the scripts are JSON data blocks (`jsonDataBlock()`), escaped so that no value can end the block (tested with `</script>` in a name).
- All actions run before the list is read; bulk actions prepare their statement once and run in one transaction; the tag check uses a bound parameter.
- The language switch no longer uses an inline `onchange` handler (all pages).
- New browser test suites for both pages (`test_page_all_signatures.py`, `test_page_generator.py`); the security suite checks the strict policy and that these pages contain no inline code. See `docs/SECURITY_REVIEW.md`.

## 2.0.0

The first release of version 2. Everything from the betas 2.0.0-beta.1 to beta.4 plus the final polish.
Coming from 1.9.0: read *Upgrade* at the end of this section.

### Highlights
- **Gmail / Google Workspace connector (beta feature).** *Distribution -> Gmail* (administrators only) writes the signatures into the Gmail settings of your Workspace users through the Gmail API, with a service account and domain-wide delegation for exactly one scope (`gmail.settings.basic`). Off by default - while it is off, SubSignature never contacts Google. Allowed domains, *Preview* (computed locally), *Test connection* (read only), synchronisation for all or one address, backup and *Restore original* of the previous Gmail signature, command-line tool `tools/gmail_sync.php` for cron. Each mailbox appears as device *Gmail* in the sync-status badge. Setup: `docs/GMAIL.md`. The connector stays marked *beta* until it has run in more Workspace domains.
- **Hide when empty.** A line whose field is empty disappears completely - label ("Tel:"), icon, separator and line break included. Text sections `{{#PHONE}}Tel: {{PHONE}}<br>{{/PHONE}}` (plus `{{^PHONE}}...{{/PHONE}}` as fallback) for every placeholder, and the attribute `data-if-filled="PHONE"` / `data-if-empty` on whole elements such as table rows (several fields: `data-if-filled="PHONE MOBILE"`). Same result on the server, in every preview and in every client. Guide: `docs/TEMPLATES.md`.
- **Template Editor:** *Hide when empty* tool (choose the field, then *Selected text* or *Whole line / table row*, or *Remove line rule*), a **Template check** that lists fields without a rule and adds the right rule with one click, and the preview switch *Optional fields empty*. Lines with a rule are outlined.
- **Optional fields *Mobile* and a free field.** `{{MOBILE}}`, `{{MOBILE_CLEAN}}` (for `tel:` links) and `{{CUSTOM}}` - the administrator names the free field (e.g. department, pronouns) under *System -> Settings -> Company details*. In the generator (folded *More fields* section), the edit dialog, CSV import/export, LDAP import (`mobile` mapped by default) and the API.
- **Optional job title and phone:** *System -> Settings -> Company details -> Required fields*. Default unchanged (both required). Generator, edit dialog and CSV import (the columns `role` / `phone` become optional) follow the setting.
- **Active / inactive signatures.** All Signatures: a switch on every signature (green = active, red = inactive) plus *Activate* / *Deactivate* for the selected ones, an *Inactive* badge and a status filter with counts. An inactive signature keeps all its data, but no client receives it any more - what is already installed stays as it is.
- **New navigation.** The menu is grouped by task - *Signatures* (Generator, All Signatures, Import & Export), *Design* (Templates, Images), *Distribution* (API Tokens, Gmail), *System* (Users, Settings, System Logs) - and every group can be folded away (remembered per browser, the group of the current page always opens). Pages that belong together share one entry with tabs: *Templates* (Overview, Editor, Backup) and *Import & Export* (CSV Import, LDAP Import, Export); their addresses stay the same. Profile, password, about, language, colour theme and sign out sit in the **user menu** at the bottom. The sidebar can be narrowed to icons; on phones a menu button opens the navigation (before, small screens had no menu).
- **Settings search** on *System -> Settings*: type *smtp*, *ldap*, *required* ... and jump straight to the setting, also on other pages (LDAP, Gmail, API tokens, images, users).
- **Unsaved changes are not lost by accident.** Template Editor, generator, settings, LDAP and Gmail settings, profile, password and token forms: leaving the page with unsaved changes makes the browser ask *Leave page?* (Leave / Cancel). Saving never asks. The Template Editor also shows an *Unsaved changes* marker, asks before another template is loaded over changes, and saves with **Ctrl+S** (Cmd+S).
- **Copy signature** (Generator, *My Signatures*, preview in All Signatures): copies the finished signature as formatted text for the signature settings of Outlook, Outlook on the web or Gmail - the way to use SubSignature as the template source for **Microsoft 365** today. Direct support through an Outlook add-in is planned.
- **HCL Domino agent 0.6.0:** asks for inactive signatures and leaves their mail files exactly as they are. Agent 0.5.3 keeps working with 2.0 (for it an inactive signature looks deleted, so its `on_deleted` setting applies - default `keep` = the Notes signature stays).

### Changed
- **LDAP import:** nothing is selected in the preview any more - tick the entries or use *Select all* / *Only new and changed*; *Select none* is now *Deselect all*. The confirmation shows how many signatures will be imported (new / to update / unchanged); *Import selected* stays disabled while nothing is selected.
- **No pictures from other sites in the browser:** the Content-Security-Policy only allows pictures from the server itself, `data:`/`blob:` and the hosts listed under *Image hosts for embedding* (before: any https/http address). Pictures on an allowed host keep working.
- The shipped templates (Default, Pro, Modern, Compact, Minimal) hide empty job title, phone and mobile lines. With all fields filled their output is byte for byte the same as in 1.9 - clients reinstall only signatures with empty fields. The demo template *Default* no longer contains a hard-coded mobile number and web address.
- CSV export: new columns *Mobile*, *Custom*, *Active* at the end (the existing columns keep their position).
- API: every signature carries `mobile`, `custom` and `active`; inactive signatures are left out by default (pre-2.0 clients simply stop installing them), `include_inactive=1` lists them with `"active": false`.
- Pages with wide forms or tables no longer run off the screen on phones, and a wide template no longer pushes the generator page sideways (its preview scrolls instead).
- New screenshots in the README.
- Documentation: `docs/TEMPLATES.md` (new), Gmail, Microsoft 365, inactive signatures, new placeholders, new menu paths.

### Security
- Review of all new code; see `docs/SECURITY_REVIEW.md` (section 2.0.0). Gmail connector: only the two fixed Google endpoints, HTTPS with certificate verification, no redirects, size limits, key stored encrypted and never shown, the key file's own URLs ignored, administrators only, POST + CSRF, audit events `GMAIL_*`, lock against parallel runs.
- Template rules are applied to the template only, before the values are inserted - a value can never open, close or create a rule; the result is sanitised again.
- Activating / deactivating is limited to the user's own signatures (staff: all), checked in the `UPDATE` itself; audit events `SIGNATURE_ACTIVATED` / `SIGNATURE_DEACTIVATED`.
- Navigation: hiding a menu entry is presentation only - every page checks the rights itself. The browser stores only layout choices, checked against fixed patterns. New include files answer 404 when called directly. No external files, no new inline scripts.

### Upgrade from 1.9
1. Back up `private_data/` (database **and** `secret.key`).
2. Replace the files, keep `private_data/`. If you changed one of the shipped templates in `public_html/templates/`, keep your version - the *Template check* in the editor then shows which lines still need a rule.
3. Open SubSignature once: the database is updated automatically (schema version 10: columns `mobile`, `custom`, `is_active` - all existing signatures stay active - and the table `gmail_mailboxes`).
4. Optional: update the HCL Domino agent to 0.6.0 (recommended before you deactivate signatures when `on_deleted = restore` or `remove`). The desktop agent stays 1.0.0-rc2.

### Notes
- New PHP requirement only for Gmail: the `curl` and `openssl` extensions.
- `private_data/` should have mode `750`, `secret.key` `600` (SubSignature creates it that way; *System -> Settings -> System status* warns otherwise).
- All new interface texts are translated into the 18 languages; right-to-left (Arabic) and the dark theme are supported.

## 1.9.0

### Highlight: HCL Notes / Domino support
- **SubSignature now brings signatures into HCL Notes.** The new **SubSignature agent for HCL Domino** (`subsignature-domino/`, LotusScript server agent 0.5.3) fetches the signatures with `notes=dxl` and writes them into the users' Notes mail files as **native Notes rich text** - tables, fonts, colours, links and embedded pictures stay exactly as designed. Together with the desktop agent (Outlook / Thunderbird), every common mail client of a company is now covered.
- **Safe to introduce:** the default mode `SHOW` is a dry run, `test_address` tests a single mailbox, `limit` processes only the first N signatures; the previous signature is backed up and can be restored (`RESTORE`).
- **Several mail servers:** one central server writes the mail files of the others ("Trusted servers"), or the agent runs on every mail server. Nightly schedule or manual start (`start-agent.lss`).
- **Visible in SubSignature:** every mail server reports its result, shown as device *Domino <server>* in the sync-status badge and under *System Logs -> API Requests*.
- Configurable handling of signatures deleted in SubSignature (keep / restore / remove); unchanged signatures are not written again. Large signature lists are read without the 64 KB limit of LotusScript strings.
- Tested on Domino 14.0 FP5; setup and troubleshooting in `subsignature-domino/README.md`.

### Added
- **LDAP Import -> Delete LDAP configuration:** one button deletes all LDAP settings (server, service account and its encrypted password, filter, attribute mapping, import defaults) after a confirmation and returns the page to its defaults. Open previews are deleted too; imported signatures are kept; the action is written to the audit log.
- **System status** (Admin -> Configuration) shows three more security switches: HTTPS enforced (`FORCE_HTTPS`), API over plain HTTP (`API_ALLOW_HTTP`) and self-registration.
- The user filter on *All Signatures* marks your own account with *(me)*.

### Changed
- **All Signatures: administrators and technicians see the signatures of all users by default** (before: their own). One user can still be chosen in the filter; normal users only ever see their own signatures.
- **Self-registration is off by default.** On new installations - and on existing ones where the configuration page was never saved - accounts are created by an administrator; it can be enabled under *Admin -> Configuration*. Installations that saved the configuration keep their setting: please check it under *Admin -> Configuration* (the System status panel now shows it). The login page only shows the sign-up link while registration is on.
- **Better readability (contrast) in light and dark mode:** muted texts, hints, the green / amber / red buttons, primary buttons and the active menu entry in dark mode now meet the WCAG AA contrast minimum (4.5:1). Disabled buttons look disabled.
- **Manage Templates:** the usage column counts *signatures* (it said "Users"); deleting a template that is in use says how many signatures will switch to the default template; all messages are translated.
- The *Compact* template uses the bundled icons instead of pictures from example.com - all URLs stay local.

### Fixed
- **Template Editor in dark mode:** the input fields of the editor's dialogs (link, image, table, colours ...) showed almost white text on a white field. Dialogs, fields, labels and tabs now follow the theme.
- Renaming or deleting the template that the LDAP import uses as its default left a dangling name; it is now updated (rename) or reset to the system default (delete).
- The backup page showed a hard-coded version "v1.0.1".
- The built-in fallback template of the Template Editor used CSS variables of the application, which do not work in mail clients.

### Security
- **Delete All** on *All Signatures* is checked on the server: the request carries the number of signatures the user confirmed, and nothing is deleted when the list no longer matches (changed meanwhile or a broader scope than shown). Without a user selection or filter the confirmation says explicitly that it means the signatures of **all users**.
- **No more log flooding:** events an anonymous client can repeat at will (invalid CSRF token, rate limit reached, locked account) and API requests refused before the token check (unknown endpoint, plain HTTP, wrong method) are stored at most once per minute per address and reason - they can no longer fill the disk or push real entries out of the logs.
- **Look-alike accounts:** new usernames and email addresses must be unique regardless of upper and lower case ("Admin" next to "admin" is refused); the same applies when a profile's email address is changed.
- *Manage Images* no longer shows message texts taken from the URL (`?message=` / `?error=`), which could be used to display misleading text inside the application.
- Robustness: array values in `?user_id[]=` (All Signatures), `?edit[]=` (Template Editor) and `?error[]=` no longer cause an error page; the Template Editor refuses templates that are not UTF-8; avatar initials are escaped.
- Audit log: renaming a template and changing the default template are recorded.

### Notes
- No database changes. Update by replacing the files; `private_data/` stays as it is.
- 42 new interface texts, translated into all 18 languages.
- Desktop agent unchanged (1.0.0-rc2), Domino agent 0.5.3.

## 1.8.0

### Added (System Logs: API requests of the clients)
- **New tab System Logs -> API Requests.** Every request of a client - the desktop agent (Outlook / Thunderbird, Windows and Linux), the HCL Domino agent or your own scripts - is logged with time, result, endpoint, token, client (device name for status reports, otherwise the program's User-Agent), IP address, number of signatures and duration.
- **Exact reason for refused requests.** The client still only receives a generic `unauthorized`; the log shows whether no token was sent, the token is unknown, **revoked** or **expired** - so an agent that still uses an old token is found in seconds.
- **"Clients in the last 24 hours"** overview on the same tab: one row per client, token and address with last-seen time, number of requests and errors.
- New statistic **API Requests (24h)** (with the number of errors) on the System Logs page; filter **Only errors**.
- **Admin -> Configuration -> API request log:** log *all requests* (default), *only errors* or *off*, and keep them 1-365 days (default 30).

### Added (API: device name and embedded images)
- **Device name in the API log.** Clients can send the header `X-SubSignature-Device`; the desktop agent 1.0.0-rc2 sends its installation ID with every request, so **API Requests** shows which PC fetched signatures (before, only status reports carried a device name). Informational only.
- **Images of a signature Base64-encoded through the API**, for clients that cannot download images themselves (HCL Notes/Domino):
  - `GET /api/v1/signatures?images=meta` lists every image of a signature (`src` as in the HTML, status, SHA-256, type, size); `images=inline` also returns the data, once per image and response.
  - `GET /api/v1/images/{sha256}` returns one image - for clients with small response limits.
  - Images from **Manage Images** (`img/...`) and `data:` images are always delivered; images on other servers only from the hosts listed under **Admin -> Configuration -> Image hosts for embedding** (empty by default).
- System status: the `curl` extension (optional, needed for images from other hosts).

### Added (HCL Notes / Domino: signatures as Notes rich text)
- **`GET /api/v1/signatures?notes=dxl`** (also `/signatures/{id}`) delivers every signature additionally as **HCL Notes rich text in Domino XML (DXL)**, with the pictures embedded. A Domino agent imports it with the DXL importer into the mail file's signature (`Signature_Rich`), where it is stored exactly like a signature set up by hand in Notes: pictures inline, tables, fonts, colours and links intact, no attachments. (Letting Notes convert the HTML itself turns the pictures into attachments and loses CSS and table layout.)
- The conversion covers text formatting from inline styles and HTML attributes, paragraphs, line breaks, alignment and spacing, links (http, https, mailto, tel), pictures with their display size, tables with column widths, cell borders, background colours, vertical alignment and spans (layout-only tables are unwrapped), horizontal rules and simple lists. The answer reports pictures that could not be embedded (`images_missing`, `complete`) and what Notes cannot show (`warnings`).
- Pictures come from the same sources and pass the same checks as the embedded images above.
- System status: the `dom` extension (optional, needed for the Notes output).
- Tested with a proof-of-concept Domino agent on Domino 14.0 FP5.

### Added (All Signatures: show all signatures)
- **New button "Show all signatures"** above the list: the signatures open one at a time in a large preview, with an arrow on the left and on the right to go to the previous / next one - like browsing pictures. It shows exactly the signatures of the list, in the current filter and sort order (user, search, template, tag, source).
- Below each signature: name, owner (when all users are shown), sync status (click for the device details), tags, role, email, template, source and date; a counter shows the position (*3 of 57*), and **Download** saves the shown signature.
- **Keyboard:** left / right arrow to browse, Home / End for the first / last signature, Esc to close. In Arabic (right to left) arrows and keys are mirrored.
- **Desktop / Mobile** switch: shows the signature at the width of a phone screen (375 px); the choice is remembered in the browser.
- The **preview button (eye) of a row** opens the same view at that signature, so you can browse on from there.
- Signatures are loaded one by one when needed (the neighbours in advance, so browsing is instant), also for lists with thousands of signatures. The page itself got lighter: the list no longer carries a hidden copy of every signature's HTML.

### Fixed
- **Download on All Signatures** of another user's signature (administrators and technicians) went back to the Generator instead of downloading the file. Administrators and technicians may now download every signature - the same scope they already have in that list; users still only their own.

### Changed (messages)
- **All messages look the same on every page.** Success messages are green, errors red, warnings yellow and notes blue - with the same box, icon and position at the top of the page, in light and dark mode. This fixes **System Configuration**, where "Configuration saved successfully." (and other messages) appeared as plain text, and the same problem on **API Tokens**, **Images** and **Templates**.
- One shared implementation: `alertBox()` / `flashAlerts()` in PHP and `js/alerts.js` for messages created in the browser. The pages' own message styles (login, installer, export, CSV import, user management, ...) were removed.
- Browser pop-ups (`alert()`) for errors and hints (copy failed, template name missing, CSV file too large, passwords do not match, CSV requirements) are now shown as the same in-page message.
- Messages on Images and Templates no longer disappear after 5 seconds; an error stays until you leave the page, as everywhere else.
- The CSV import result page starts with a summary message (green, or yellow when rows failed).
- Messages no longer carry their own emoji (the icon of the message box shows the type); the four affected texts were renamed in all languages, their translations are kept.

### Security / privacy
- **No request leaves your server from the interface.** All assets (scripts, styles, icons) were already hosted locally; the template editor now also pins Jodit's optional helpers explicitly: the code editor (Ace) is loaded from this server, the external HTML beautifier and Google Fonts are switched off. Before, they were only blocked by the Content-Security-Policy.
- `Permissions-Policy` additionally disables the browser's ad-topic API (`browsing-topics=()`).
- API log: the token itself is never stored (only its ID and label), query values are shortened, only known parameters are recorded. Refused requests from a blocked address or a throttled token are recorded at most once per minute, and the table is capped (retention setting plus at most 200,000 rows), so the log cannot be flooded.
- System Logs show all times converted from the database's UTC to the server's time zone.
- Signature viewer: the server returns one signature per request with the list's own scope and filters (users can never reach other users' signatures, staff only the selected scope); a signature outside the scope answers exactly like a deleted one. The signature is sanitised by the server, again in the browser, and shown only in a fully sandboxed frame (no scripts, forms or popups); all other values are inserted as text. The JSON answer contains no literal `<`, `>`, `&` or quotes, and an ended session shows a message instead of loading the login page.
- Notes output: the DXL is generated from scratch (fixed element names, every text and attribute value escaped, colours, sizes and font names normalised, links limited to http/https/mailto/tel) and checked before it is returned against an allow-list of rich-text elements (no code, formulas, buttons, fields, references, comments or entities) and parsed as XML - it can never carry executable Notes content. Answers with `notes=dxl` are pure ASCII and state the exact length, so a client can detect alteration or truncation; at most 20 signatures per page and 3 MiB of pictures per signature.
- Image embedding cannot be used to reach internal systems: remote images only over https from listed host names (no IP literals, ports or user names), no redirects, no proxy, the host's addresses must all be public (no loopback, private, link-local, carrier-grade NAT, multicast, documentation or reserved ranges) and the checked address is pinned for the connection (no DNS rebinding). Size limit 1 MiB, PNG/JPEG/GIF detected from the content (SVG is never delivered), at most 3 new downloads per request, results cached (24 h, failures 10 min). Changes to the host list are written to the audit log.

### Changed (requirements)
- **PHP 8.0 or newer** is now the documented requirement (as in the README badge); the installer checks for it. PHP 7.4 no longer receives security fixes from the PHP project - an existing installation on 7.4 keeps running, the system status panel shows a warning.

### Added (database)
- Schema v8: table `api_request_log`, settings `api_log_mode` and `api_log_retention_days`.
- Schema v9: table `image_cache`, setting `image_embed_hosts`.

### Changed (documentation)
- README rewritten for clarity and search: what SubSignature is in one sentence, central signature management and the desktop clients for Windows and Linux first in the feature list, a FAQ, and consistent requirements (PHP 8.0+).
- `docs/API.md`: how API requests are logged, the device header, embedded images, HCL Notes rich text. `docs/SECURITY_REVIEW.md`: controls for 1.8.0.
- The 52 new interface texts are translated into all 18 languages.

### Upgrade notes
- Copy the files, keep `private_data/`, reload once. The migration to schema v8 runs automatically; logging starts with the next API request.
- The desktop agent works unchanged; update to 1.0.0-rc2 to see the PC names of signature fetches in the API log.

## 1.7.0

### Added (sync status)
- **"Out of date" after an edit.** The agent now reports which version of a signature it applied (`html_sha256`); All Signatures compares it with the current version. As soon as a signature - or its template, or the company details - changes, the badge turns yellow **Out of date** and turns green again once the agent has fetched and applied the new version.
- **Several devices per signature.** Every agent installation (device) is tracked separately; the badge counts them, e.g. **2/2 up to date** or **1/3 up to date**. With one device it names the state (*Up to date*, *Out of date*, *No recent sync*, *Synced with warning*, *Sync error*).
- **Sync details dialog:** click a badge to see every device with its state, last report time, agent version and message (also works on touch screens, where tooltips do not exist).
- **Admin -> Configuration: forget silent devices after N days** (`status_device_retention_days`, default 30, 1-365) - a replaced laptop stops counting and is removed.
- Agent 0.5.0-alpha: sends `html_sha256` with every status item; `subsignature-agent status` shows the device ID (the name in the server's device list) and whether status reporting is on.

### Fixed
- **API Tokens page aborted with "An internal error occurred"** (1.6.0): a translation helper was called without its parameters. Fixed; `eth()` now tolerates a missing parameter list so this cannot break a page again.
- **Edit signature dialog:** the text fields showed a dropdown arrow; they are plain text fields now.
- Agent: the last German program output (`status` header, a configuration error) is now English.

### Added (database)
- Schema v7: table `signature_device_status` (one row per signature and device, with `html_sha256`), replacing 1.6.0's `signature_sync_status`; existing reports are carried over. Setting `status_device_retention_days`.

### Security / behaviour
- At most 25 devices are stored per signature and silent devices are pruned, so a `status:write` token cannot grow the table without bound.
- `html_sha256` is validated (64 hex characters) and only compared with the server's own hash; it never affects what clients receive.

### Changed
- `POST /api/v1/status`: optional `items[].html_sha256`; reports are stored per `device_id`.
- Docs: `docs/API.md`, `README.md`, `docs/SECURITY_REVIEW.md`, `subsignature-agent/README.md` and `subsignature-agent/docs/API.md` (which had not mentioned the status report yet).
- The 15 new interface texts are translated into all 18 languages.

### Upgrade notes
- Copy the files, keep `private_data/`, reload once. The migration to schema v7 runs automatically and keeps the 1.6.0 status reports (they show as the device that reported them).
- Update the agents to 0.5.0 to get "Out of date" detection for template and company-detail changes; agents from the 1.6.0 package (0.4.0-alpha) keep working, but for them only edits of the signature itself are detected (by comparing timestamps).

## 1.6.0 (Never Released)

### Added (desktop agent integration)
- **The desktop agent now reports back.** After a real sync (not `check`), the Go agent (`subsignature-agent/`, Windows and Linux) tells the server whether each signature it applied actually worked - `ok`, `warn` (e.g. no matching Outlook account) or `error` - via the new `POST /api/v1/status` endpoint. Configurable per install with `<report-status>` in `config.xml` (default on); a dry-run `check` never reports, and neither does an aborted/rate-limited run.
- **New API token scope `status:write`**, separate from `signatures:read`. **Admin -> API Tokens** now shows a checkbox per scope instead of a single implied one; a token can have either, both, or be revoked independently of the other.
- Agent: a stable per-install `device_id` (random, generated once with `crypto/rand`, kept in the local state file) is sent with every status report so the admin can tell installs apart; it is never used for authentication.

### Added (All Signatures)
- **Edit a single signature** directly from All Signatures (pencil icon): name, role, email, phone and template, plus tags for administrators and technicians. Normal users can edit their own signatures. Editing an LDAP-sourced signature warns that the next LDAP re-import will overwrite the change.
- **Sync-status badge** on every signature (grey = never reported, green = synced and fresh, yellow = synced but outdated or reported a warning, red = the agent reported an error), with a tooltip showing the last report time, device and message.
- **Admin -> Configuration: sync freshness window** (`status_freshness_hours`, default 6, 1-168) - how long a successful report stays "green" before turning "yellow".

### Added (database)
- Schema v6: new table `signature_sync_status` (one row per signature, written only by `POST /api/v1/status`), setting `status_freshness_hours`. Migrated automatically.

### Security / behaviour
- **Closed a defense-in-depth gap in the new edit action:** `update_one`'s `UPDATE` statement now repeats the same `AND user_id = ...` ownership condition that `delete_one` already enforced directly on its SQL statement, instead of relying only on a `SELECT` check beforehand; a `0`-row update rolls back and reports "not found". Found and fixed before release - see `docs/SECURITY_REVIEW.md`.
- `POST /api/v1/status` can only write the sync-status columns of a signature that already exists, never its content; all fields are validated and length-capped server-side, timestamps are server-set, and it has its own, smaller rate-limit bucket.

### Changed
- `docs/API.md` rewritten: no longer describes a hypothetical Python agent - it documents the real Go agent that already exists, plus the new `POST /api/v1/status` endpoint and the `status:write` scope.
- The 23 new interface texts (edit dialog, sync-status badges and tooltips, the freshness-window setting, token permission checkboxes) are translated into all 18 languages.

### Upgrade notes
- Copy the files, keep `private_data/`, reload once. The migration to schema v6 runs automatically.
- Existing API tokens keep their current scope (`signatures:read`); grant `status:write` explicitly to any token whose agent should report sync status.
- Agents built before 1.6.0 keep working against the read endpoints unchanged; update them (and give their token the `status:write` scope) to get the sync-status badge filled in.

## 1.5.0

### Added
- **Multi-language interface (18 languages):** en, de, es, fr, it, pt, nl, pl, tr, ru, uk, ar (right-to-left), hi, id, zh, ja, ko and bs (Bosanski). One JSON file per language in `public_html/lang/`; English text is the key, missing keys fall back to English. New module `includes/i18n.php` (`t()`, `et()`, `eth()`, `tj()`, `langSwitcher()`, ...).
- Language detection (cookie, then browser, then administrator default), language switcher in the sidebar and on the login / install pages (`set_language.php`, POST + CSRF), per-user language stored in `users.language`, system-wide default language in Admin -> Configuration.
- RTL layout support (`dir="rtl"`, mirrored sidebar and controls); signature previews always stay left-to-right.
- Template editor follows the interface language (Jodit).
- **Company-wide placeholders** `{{COMPANY}}`, `{{WEBSITE}}`, `{{ADDRESS}}`, `{{DISCLAIMER}}`, maintained in Admin -> Configuration -> Company details; usable in every template, in the generator preview, downloads and mails.
- **System status** panel in Admin -> Configuration (PHP version/extensions, writable directories, data directory location, secret key, installer leftovers).
- Drop-in languages: a new `lang/<code>.json` appears in the menu automatically once `"name"` (and optionally `"dir": "rtl"`) is set in its `@meta` block; no code change needed.
- Contributor tooling: `tools/i18n.php` (`extract`, `check`, `new <code>`, `sync`) and `docs/TRANSLATING.md`.

### Added (roles)
- **New role "Technician"** between user and administrator. A technician has access to everything except **Users**, **System Configuration** and **System Logs**: template editor / manager, images, template backup, LDAP import, API tokens, sending signatures, All Signatures for all users (filters, bulk actions, tags), CSV import / export and ZIP download for any user. The role matrix is in the README (*Roles*).
- Administrators assign the role under **Users -> Change role** (modal with User / Technician / Administrator; replaces the promote / demote buttons) and when creating a user (new *Role* field). Public self-registration always creates a normal user, whatever is posted.
- The sidebar shows the role (Administrator / Technician / User); the admin block of the menu is split so a technician only sees the entries they may use; the Users page has a *Technicians* counter.
- Central helpers in `includes/config.php`: `isAdmin()` (administrators only, unchanged meaning), `isTechnician()`, `isStaff()`, `requireStaff()`, `requireAdmin()`, `roleLabel()`; an unknown role value counts as "user".
- No schema change: `users.role` simply accepts the value `technician`.

### Added (imports)
- **Tag for imports:** the CSV import and the LDAP import can put an existing or a new tag on every imported signature (administrators only; a new tag is created when the import runs, not while previewing). The tag shows up in All Signatures and can be used as a filter.
- **LDAP import: sortable preview** - click a column header (status, name, email, role, phone, assigned user) to sort; the selection is kept.
- **LDAP import: green "Import successful" summary** with created / updated / unchanged / tagged counts and a link to the imported signatures. (The message was shown before, but the page had no styling for it.)
- Docs: the desktop agent is now planned in **Python** for **Windows, Linux and macOS** (docs/API.md rewritten accordingly); Bosnian (`bs.json`) is listed as the 18th language.

### Added (signature overview)
- The sidebar entry **"My Signatures" is now "All Signatures"**.
- **New filters** in All Signatures: by **template** (only templates in use, with counts), by **tag** (including "Without tag") and by **source** (manual / CSV / LDAP), plus sorting (newest, oldest, name, email, template). The filter state survives infinite scroll, deleting and bulk actions; template and source badges on each signature are clickable filters.
- **Tags:** coloured labels managed by administrators (Manage tags; 1-32 characters, 8 colours, max. 100), bulk *Add tag* / *Remove tag*, shown as chips on each signature. Normal users see the tags of their own signatures read-only.
- **Bulk "Change template"** for the selected signatures (administrators: any, users: their own).
- Database schema v5: tables `signature_tags` and `signature_tag_map`, indexes on `template` and `source`; migrated automatically.

### Security / behaviour
- **"Delete All" now deletes exactly the signatures the current filter shows** (previously the whole selected user scope, even when a search was active). The audit log records the scope and the number of deleted signatures.
- Tag operations are administrator-only on the server side (403 otherwise), POST + CSRF, prepared statements only; colour and sort values are whitelisted, tag names are validated and always escaped; template changes accept only existing template files.

### Security (roles and templates)
- Every privileged page and action checks the role on the server: the Users, System Configuration and System Logs pages (and every POST action on them) stay administrator-only; a technician who requests them is redirected and an `UNAUTHORIZED_ACCESS` event is written to the audit log. Role changes are audit-logged (`ADMIN_ROLE_CHANGED`, old and new role).
- **Last administrator protection is now atomic:** demoting, deactivating or deleting an administrator only succeeds while another active administrator exists (checked inside the SQL statement, so two administrators acting at the same moment cannot lock the system out).
- **LDAP bind password:** changing server, port, encryption, certificate verification, CA file or bind DN now requires entering the bind password again; the stored password is never sent to a changed connection. This prevents anyone who may edit the LDAP settings from redirecting the service account to a rogue server.
- **Template sanitizer rewritten (`sanitizeTemplateHtml()`).** The old regular-expression filter could be bypassed (for example `<img/onerror=...>`, `<img src="x"onerror=...>`, `<svg/onload=...>`, a `>` inside an attribute value, HTML-entity encoded `javascript:` URLs, `<!-->` comment tricks). The new one tokenises the HTML, rebuilds every tag from the attributes it actually parsed (always double-quoted), drops `on*` and `srcdoc`, allow-lists URL schemes (`data:` only for raster images), cleans `<style>` blocks and `style=""` attributes, removes scripts, frames, plug-ins, forms, SVG/MathML, templates and other raw-text elements together with their content, escapes an incomplete `<` and fails closed. It runs on save, import, preview, send and render, so templates stored by older versions are cleaned as well, and the finished signature is sanitized again after the placeholders are filled in. Checked with 100+ attack strings in a real browser (no script execution, idempotent); the shipped templates render unchanged.
- The browser-side sanitizer (`js/safe-html.js`) uses the same URL allow-list, also removes SVG/MathML, `<template>`, media and raw-text elements and cleans `<style>` text.
- Inline `<svg>` / MathML, `<title>`, `<link>`, `<form>` and media elements are removed from templates (mail clients do not render them anyway).

### Changed
- **LDAP import reworked - signatures only.** The import no longer creates, updates or deactivates user accounts; it creates signatures from the directory data (name, role, email, phone). The options "Create a signature for each user", "New accounts are active" and "Deactivate accounts missing in the directory" were removed.
- **Selection in the preview:** choose which directory entries are imported (checkboxes, filter, *Select all* / *Only new and changed* / *Select none*, live counter).
- **Target user dropdown:** assign the imported signatures to a specific SubSignature user, or *Automatically by email address* (matches the active user with the same email, others are skipped). Preselected from the new configuration value "Assign signatures to".
- **Template dropdown:** choose the template for imported signatures (default: system default template); optionally apply it to signatures that were imported earlier.
- Re-import is idempotent: imported signatures remember the directory's unique ID (or DN) and are updated instead of duplicated; manually created and CSV-imported signatures are never touched. The target/template can be changed in the preview without querying the directory again.
- The directory result is limited to 5000 entries per run, with a notice when truncated.
- Database schema v4 (`user_signatures.ldap_key`); migrated automatically on first request.
- Database schema v3 (`users.language`); migrated automatically on first request.
- `.htaccess` also denies direct access to `/lang/`.
- README credits list the licence of each third-party asset.

### Upgrade notes
- Copy the files (for example `rsync -avc`), keep `private_data/`, reload once with Ctrl+F5. The migrations to schema v3, v4 and v5 run automatically.
- The technician role needs no migration. Existing users keep their role; assign the new role under Users -> Change role.
- The stricter template sanitizer is applied when a template is rendered. If a template of yours used inline SVG, `<link>` or `<title>`, re-check its preview.
- Changing the LDAP server, port, encryption, certificate settings or bind DN now asks for the bind password again.
- Nginx users: add `/lang/` to the deny list.
- Users that were created by an earlier LDAP import stay as they are (they can be kept or deleted under Admin -> Users); the import does not touch accounts any more.
- The translations are machine-quality; native-speaker review is welcome.

## 1.4.0

### Added
- LDAP / Active Directory **import** (no LDAP login): presets, free attribute mapping, LDAPS/STARTTLS with certificate verification, test connection, preview before import, transactional apply, optional signature creation, optional deactivation of accounts that left the directory.
- Read-only **token API** (`/api/v1/`) and token management (Admin -> API Tokens) as preparation for the Outlook/Thunderbird desktop agent; documentation in `docs/API.md`.
- Central bootstrap (`includes/bootstrap.php`), versioned database migrations (`PRAGMA user_version`), optional `private_data/config.local.php`.
- DB-backed rate limiting, audit events for admin actions, log retention.
- Encrypted storage of the SMTP and LDAP bind passwords.
- Option to disable self-registration.
- Light / dark / system **colour theme** (`css/theme.css`, `js/theme.js`) with a switch in the sidebar; template editor and signature previews are theme-aware (previews stay white). Works in Chrome, Firefox and Safari; Jodit and Ace follow the theme.
- **Cache busting:** all local CSS/JS URLs carry `?v=<file mtime>` (`assetUrl()` in `includes/helpers.php`) and `.htaccess` sends `Cache-Control: no-cache` for `*.css` / `*.js`, so browsers never keep a stale stylesheet after an update (a cached old `style.css` combined with the new theme showed white elements in Firefox).
- `docs/SECURITY_REVIEW.md`, `SECURITY.md`, `private_data/config.local.php.example`.

### Security
- All state-changing actions are POST + CSRF protected (previously many were GET links).
- Content-Security-Policy and a complete set of security headers; sandboxed template preview.
- XSS fixes (reflected messages, `innerHTML` sinks, CSV double encoding), server- and client-side HTML sanitizing for templates.
- Hardened sessions (private directory, idle/absolute timeout, DB re-validation per request, invalidation on password change).
- Brute-force protection per IP and per username; no user enumeration by timing or messages.
- CSV formula-injection protection, import limits, upload validation.
- Removed a hard-coded privileged login name.
- Apache: dotfiles/databases/logs denied, `Authorization` header passed through, API routing.

### Fixed
- "Account deactivated" notice never shown; wrong "Administrator" label for normal users; `{{PHONE_CLEAN}}` not replaced in downloads and mails; `email_notification.html` listed as a signature template; registration rate limit counted page views; typo in the default template image URL.

### Changed
- All code comments are in English. The UI layout is unchanged (small fixes only).
- Rollout and bulk download no longer use unauthenticated or GET-driven batches.

### Removed
- Unused/legacy files: `template_manager.php`, `clear_preview.php`, `clear_import_session.php`, `get_signature_count.php`. `login.php` now redirects to `index.php`.

### Upgrade notes
- After copying the files, reload once with Ctrl+F5 (Ctrl+Shift+R) if the layout still looks wrong; later updates refresh automatically.
- Back up `private_data/` first. The database is migrated automatically on first request.
- Back up `private_data/secret.key` together with the database from now on.
- CSV rows imported with earlier versions were stored HTML-encoded; re-import them if they show `&amp;`-style text.
