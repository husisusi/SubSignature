<h1>
  <img src="https://raw.githubusercontent.com/husisusi/SubSignature/main/public_html/img/subsig_logo.png"
       alt="SubSignature logo - self-hosted email signature management"
       height="100"
       style="vertical-align: middle;">
  SubSignature
</h1>

**Free, open-source and self-hosted email signature management for Outlook, Thunderbird,
HCL Notes and Gmail (Google Workspace) - with a desktop client for Windows and Linux, a server
agent for HCL Domino and a Gmail connector.**

> **Version 2.1:** [scheduled LDAP import](#scheduled-ldap-import-21) (cron) - new people get a
> signature automatically, entries without an email address are ignored, people who left can be
> deactivated, with a safety brake and administrator approval of the LDAP settings. 2.1.1 adds the
> [email address rules](#email-addresses-in-signatures-211): users only use their own address, and
> a duplicate address deactivates the older signature. Since 2.0:
> lines that disappear when a field is empty, optional fields *Mobile* and a free field,
> active / inactive signatures, a new navigation with settings search, a Gmail / Google Workspace
> connector (beta), *Copy signature* for Microsoft 365, and a browser policy that never loads
> anything from other sites. See [CHANGELOG.md](CHANGELOG.md) - coming from 1.9, read
> [Upgrading](#upgrading-from-1x).

![PHP](https://img.shields.io/badge/PHP-8.0%2B%20%7C%208.5-777BB4?style=flat-square&logo=php&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-Database-003B57?style=flat-square&logo=sqlite&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
[![Tests](https://github.com/husisusi/SubSignature/actions/workflows/tests.yml/badge.svg)](https://github.com/husisusi/SubSignature/actions/workflows/tests.yml)

SubSignature is a lightweight, self-hosted, central and free **email signature manager** and
**email signature generator** built with PHP and SQLite. Administrators design HTML signature
templates once; every employee gets a consistent, up-to-date signature - created in the browser,
imported from CSV or **LDAP / Active Directory**, sent by email, or installed automatically in
**Outlook** and **Thunderbird** by the SubSignature desktop agent for **Windows and Linux**,
in **HCL Notes** mail files by the SubSignature agent for **HCL Domino**, and in **Gmail** by the
optional Google Workspace connector. For **Microsoft 365** (Outlook on the web, new Outlook)
SubSignature is the central template source today; direct support through an Outlook add-in is
planned. No cloud service, no subscription, no database server.

**Privacy and security first:** the application runs entirely on your own server. No CDNs, no
external fonts, no tracking, no telemetry - every script, style sheet and icon font is hosted
locally, and nothing is sent to third parties. Since 2.0 the browser does not even load pictures
from other sites unless the administrator allows that host; the only outside service SubSignature
ever talks to is Google's Gmail API - and only when you switch the Gmail connector on.

## Contents

* [Why SubSignature?](#why-subsignature)
* [Features](#features)
* [Screenshots](#screenshots)
* [Requirements](#requirements) and [Installation](#installation)
* [LDAP / Active Directory import](#ldap--active-directory-import)
* [Email addresses in signatures](#email-addresses-in-signatures-211) - [All Signatures overview](#all-signatures-overview)
* [API for the desktop agent](#api-for-the-desktop-agent)
* [HCL Notes / Domino](#hcl-notes--domino)
* [Gmail (Google Workspace)](#gmail-google-workspace) - [Microsoft 365](#microsoft-365-outlook-on-the-web-new-outlook)
* [Languages](#languages) - [Roles](#roles) - [Security](#security)
* [FAQ](#faq)

## Why SubSignature?

* **One signature standard for the whole company.** Central HTML templates with placeholders,
  company-wide details (company name, website, address, legal disclaimer) maintained in one place.
* **Signatures arrive where people write email.** The desktop agent installs and updates them in
  Outlook (classic, Windows) and Thunderbird (Windows and Linux), the Domino agent writes them
  into HCL Notes mail files as native Notes rich text, the Gmail connector into Google Workspace
  mailboxes - and all of them report back which device, mail server or mailbox is up to date.
* **Self-hosted and free.** MIT licensed, runs on any PHP web server with SQLite - a free
  alternative to paid cloud signature services.
* **Secure by default.** CSRF protection, strict Content-Security-Policy, hardened sessions,
  roles, audit and API logs, encrypted secrets.

## Features

* **Central email signature management:** all signatures of all users in one overview
  (*All Signatures*, administrators and technicians see every user's signatures by default) with search, filters (user, template, tag, source, active / inactive), bulk actions (send,
  delete, change template, tags, activate / deactivate), inline editing, **Show all signatures** (browse the
  signatures one by one in a large preview with arrows, desktop and mobile width) and a
  **sync-status badge** per signature: up to date or out of date, counted per device
  ("2/3 up to date"). See [All Signatures](#all-signatures-overview).
* **Desktop client for Windows and Linux:** the SubSignature agent (a single Go binary, see
  `subsignature-agent/`) fetches the signatures over the API, installs them in **Outlook** and
  **Thunderbird**, sets them as default for new mails and replies, keeps them up to date and
  reports the result back. See [API](#api-for-the-desktop-agent).
* **Active and inactive signatures (new in 2.0):** a signature can be switched *inactive* in
  All Signatures (one by one or in bulk). It stays in SubSignature, but the agents and the Gmail
  connector no longer receive it - the signature already installed is left as it is. Older agents
  keep working (see [API](#api-for-the-desktop-agent)).
* **Email address rules (new in 2.1.1):** users may only use the address of their own account,
  and when an address is already in use, the older signatures are deactivated (or only a warning
  is shown). See [Email addresses in signatures](#email-addresses-in-signatures-211).
* **Gmail / Google Workspace connector (new in 2.0, beta):** writes the signatures into the Gmail
  settings of your Workspace users through the Gmail API - off by default, preview without
  contacting Google, test with one address, backup and restore of the previous Gmail signature,
  command-line tool for cron. See [Gmail](#gmail-google-workspace).
* **Copy signature (new in 2.0):** one click copies a signature as formatted text, ready to paste
  into the signature settings of Outlook, Outlook on the web or Gmail - the way to use
  SubSignature as the template source for **Microsoft 365** today.
* **HCL Notes / Domino support (since 1.9.0):** the SubSignature agent for HCL Domino (a
  LotusScript server agent, see `subsignature-domino/`) writes the signatures into the users'
  Notes mail files as **native Notes rich text** - with tables, fonts, colours, links and
  embedded pictures, exactly as designed. Dry run, test mailbox, limits, several mail servers
  (central or distributed), nightly or manual runs, backup and restore of the previous signature,
  status reports in SubSignature. See [HCL Notes / Domino](#hcl-notes--domino).
* **Email signature generator** with live preview and multiple, editable HTML templates
  (placeholders: `{{NAME}}`, `{{ROLE}}`, `{{EMAIL}}`, `{{PHONE}}`, `{{PHONE_CLEAN}}`, and since
  2.0 the optional `{{MOBILE}}`, `{{MOBILE_CLEAN}}` and `{{CUSTOM}}` - a free field whose label
  the administrator chooses, e.g. department or pronouns).
* **Hide when empty (new in 2.0):** a line whose field is empty disappears completely - label,
  icon, separator and line break included. In the Template Editor: select the line and click
  *Hide when empty*, or let the *Template check* add the rules. By hand:
  `{{#PHONE}}Tel: {{PHONE}}<br>{{/PHONE}}` or `<tr data-if-filled="PHONE">`. All placeholders,
  fallbacks and examples: [docs/TEMPLATES.md](docs/TEMPLATES.md).
* **Optional job title and phone (new in 2.0):** *System -> Settings* decides whether job
  title and phone number must be filled in; the shipped templates leave out empty lines.
* **Template editor** (WYSIWYG + code editor), image manager, template backup (ZIP).
* **Company-wide placeholders** `{{COMPANY}}`, `{{WEBSITE}}`, `{{ADDRESS}}`, `{{DISCLAIMER}}`:
  maintained once in System -> Settings and filled into every signature.
* **LDAP / Active Directory import** of signatures from directory data with selection in a
  preview, target user and template (import only, no accounts are created, no LDAP login); the
  whole LDAP configuration can be deleted with one button. Since 2.1 also as a **scheduled
  import** (cron) with automatic import of new entries, optional deactivation of people who
  left and a safety brake. See [LDAP import](#ldap--active-directory-import).
* **CSV import / export** of signatures (delimiter `,` or `;`, formula-injection safe export);
  administrators and technicians can put a **tag** on every imported signature.
* **Signature rollout by email:** administrators and technicians send signatures to users (SMTP).
* **API with bearer tokens** and fine-grained scopes (`signatures:read`, `status:write`) for the
  desktop agent and your own scripts; optionally with the signature's images Base64-encoded for
  clients that cannot download images themselves.
* **System Logs:** security events, email log, login attempts and - new in 1.8.0 - **API
  requests** of all clients (with the device name the desktop agent sends), the exact reason of
  refused requests (unknown, revoked or expired token) and an overview of the clients of the last
  24 hours.
* **User management** with three roles (**administrator / technician / user**), activation,
  optional self-registration (off by default). See [Roles](#roles).
* **18 languages** (English, Deutsch, Español, Français, Italiano, Português, Nederlands, Polski,
  Türkçe, Русский, Українська, العربية (RTL), हिन्दी, Bahasa Indonesia, 中文, 日本語, 한국어,
  Bosanski): one JSON file per language in `public_html/lang/`, automatic detection from the
  browser, switcher in the user menu and on the login page, per-user choice, system-wide default.
  See [Languages](#languages).
* **Consistent messages:** green for success, red for errors, yellow for warnings - the same on
  every page, in light and dark mode.
* **System status** panel (System -> Settings): PHP version and extensions, writable
  directories, data directory outside the web root, secret key, installer leftovers, and the
  security switches (HTTPS enforced, API over plain HTTP, self-registration).
* **Light, dark and system theme:** switch in the user menu (or top right on the login page); the
  choice is remembered per browser, "system" follows the operating system. Signature previews
  always stay on white. Static files are versioned automatically (`?v=<mtime>`), so a new
  release shows up without clearing the browser cache.
* **Clear navigation (new in 2.0):** the menu is grouped by task - *Signatures*, *Design*,
  *Distribution*, *System* - and every group can be folded away. Pages that belong together share
  one menu entry with tabs (*Templates*: overview, editor, backup; *Import & Export*: CSV, LDAP,
  export). Profile, language, theme and sign out sit in the user menu at the bottom. The sidebar can
  be narrowed to icons (remembered per browser); on phones it becomes a menu button. *System ->
  Settings* has a search box that finds every setting, also on other pages (LDAP, Gmail, ...).
* **No lost work (new in 2.0):** leaving the Template Editor, the generator or a settings page
  with unsaved changes makes the browser ask first; the Template Editor marks unsaved changes and
  saves with Ctrl+S.
* **Security by default:** CSRF protection, strict CSP, hardened sessions, brute-force
  protection, encrypted secrets, audit log. See [Security](#security).
* **Self-hosted, SQLite:** no MySQL/PostgreSQL required.

## Screenshots

**Email signature generator with live preview**
![SubSignature email signature generator with live preview](https://raw.githubusercontent.com/husisusi/SubSignature/main/public_html/img/screenshots/SubSignature_screenshot_generator.png)

**All Signatures: filters, tags, active / inactive switch and sync status**
![SubSignature overview of all email signatures with filters, tags and sync status](https://raw.githubusercontent.com/husisusi/SubSignature/main/public_html/img/screenshots/SubSignature_screenshot_signatures.png)

**User management with roles**
![SubSignature user management with administrator, technician and user roles](https://raw.githubusercontent.com/husisusi/SubSignature/main/public_html/img/screenshots/SubSignature_screenshot_user.png)

**HTML signature template editor**
![SubSignature HTML email signature template editor](https://raw.githubusercontent.com/husisusi/SubSignature/main/public_html/img/screenshots/SubSignature_screenshot_editor.png)

**CSV import of signatures**
![SubSignature CSV import of email signatures](https://raw.githubusercontent.com/husisusi/SubSignature/main/public_html/img/screenshots/SubSignature_screenshot_import.png)

**Settings with search: every setting in one place**
![SubSignature settings with search box and quick links](https://raw.githubusercontent.com/husisusi/SubSignature/main/public_html/img/screenshots/SubSignature_screenshot_settings.png)

## Requirements

* PHP 8.0 or newer (tested with 8.x), with the extensions `sqlite3`, `mbstring`, `fileinfo`,
  `zip`, and `openssl` or `sodium`.
* Optional: the `ldap` extension for the LDAP import (`apt install php-ldap`), the `curl`
  extension to deliver template images from other servers embedded through the API, and the
  `dom` extension (usually built in, `php-xml` on Debian/Ubuntu) for the HCL Notes output.
* Apache 2.4 with `mod_rewrite` and `mod_headers` (the shipped `.htaccess` is written for it).
  Nginx works with equivalent rules, see [Hardening](#hardening-checklist).
* HTTPS (strongly recommended; required for the API).
* For the desktop agent: Windows 10/11 or Linux, with Outlook (classic) and/or Thunderbird.

## Installation

1. Upload the project. The recommended layout keeps `private_data/` **outside** the web root:

   ```
   /var/www/subsignature/
   ├── private_data/     <- database, secret key, logs, sessions (writable by the web server)
   └── public_html/      <- document root
   ```

   If you cannot place it outside the web root, `private_data/.htaccess` denies all access (Apache). Alternatively set the environment variable `SUBSIG_DATA_DIR` to any directory outside the web root.
2. Make `private_data/` writable by the web server user, and only by it (for example `chown -R www-data: private_data && chmod 750 private_data`; on RHEL-based systems the user is `apache`). Do not use `chmod -R`: SubSignature creates the files inside with their own modes (`secret.key` `600`, database `640`, sessions `700`), and *System status* warns when they are wider. Never use `777`. With SELinux, also give the directory the `httpd_sys_rw_content_t` context.
3. Open `install.php` in your browser to create the database and the first administrator. The installer locks itself as soon as an administrator exists; deleting `install.php` afterwards is still a good idea.
4. Log in and configure SMTP and options under **System -> Settings** (the search box at the top finds every setting).

### Optional local configuration

Copy `private_data/config.local.php.example` to `private_data/config.local.php`:

| Constant | Purpose |
|----------|---------|
| `TRUSTED_PROXIES` | IPs of reverse proxies whose `X-Forwarded-*` headers are trusted. Leave empty if there is no proxy. |
| `FORCE_HTTPS` | Redirect HTTP to HTTPS. |
| `API_ALLOW_HTTP` | Allow the API over HTTP (testing only). |
| `LOG_RETENTION_DAYS` | Retention of audit and login logs (default 180). |

### Backup

Back up the whole `private_data/` directory **including `secret.key`**. The key encrypts the SMTP and LDAP passwords stored in the database; without it these values cannot be recovered (you would have to enter them again). Keep the key and the database backups in the same secure place, never in the web root.

### Upgrading from 1.x

1. Back up `private_data/` - the database **and** `secret.key`.
2. Replace the application files and keep `private_data/`. If you changed one of the shipped
   templates in `public_html/templates/`, keep your file; the *Template check* in the Template
   Editor shows which lines still need a "hide when empty" rule.
3. Open SubSignature once: the database is updated automatically.
4. Clients: the desktop agent and the HCL Domino agent 0.5.3 keep working. Agent 0.6.0 is
   recommended before you deactivate signatures if your Domino agent uses `on_deleted = restore`
   or `remove` (see [HCL Notes / Domino](#hcl-notes--domino)).

Menu paths changed in 2.0: *Configuration* is now **System -> Settings**, templates and images
are under **Design**, API tokens and Gmail under **Distribution**, and CSV / LDAP import and
export share the entry **Import & Export**. Profile, password, language, theme and sign out are
in the user menu at the bottom of the sidebar.

## LDAP / Active Directory import

**Import & Export → LDAP Import** creates **signatures** from directory data (name, role, email, phone) and assigns them to existing SubSignature users. It is an **import only**: **no user accounts are created** and directory users cannot log in with their directory password.

Workflow: configure → *Test connection* → *Preview* → choose entries, target user, template and an optional tag → *Import selected*. A green **Import successful** summary (created / updated / unchanged / tagged) is shown afterwards. Nothing is written before you have reviewed the preview, and the import runs in a single database transaction.

In the preview you can

* **select exactly the entries** to import - nothing is selected at first (checkboxes, filter by name or email, *Select all*, *Only new and changed*, *Deselect all*); before the import a confirmation shows how many signatures will be imported (new / to update / unchanged),
* choose with a **dropdown** which SubSignature user receives the signatures: one specific user, or *Automatically by email address* (each signature goes to the active user with the same email address; entries without a matching user are skipped),
* choose the **template** the new signatures use (default: the system default template),
* optionally put a **tag** (existing or new) on every imported signature, so the batch can be found again under *All Signatures*,
* **sort the table** by clicking a column header (status, name, email, role, phone, assigned user); your selection is kept while sorting,
* optionally apply the chosen template to signatures that were imported before,
* change target or template and click *Update preview* - the directory is not queried again.

| Setting | Notes |
|---------|-------|
| Directory type | Presets for Active Directory (`sAMAccountName`, `mail`, `displayName`, `objectGUID`, `title`, `telephoneNumber`) and OpenLDAP/generic (`uid`, `mail`, `cn`, `entryUUID`). Every attribute can be changed, so any other attribute (`mobile`, `department`, `co`, ...) can be mapped. |
| Encryption | LDAPS (default, port 636) or STARTTLS. Certificates are verified by default; a private CA file can be configured. Plain LDAP is possible but not recommended. |
| Bind account | Use a **read-only** service account. Its password is stored encrypted. |
| Base DN / filter | The AD default filter excludes disabled accounts. |
| Assign signatures to | Default target in the preview (a user or *Automatically by email address*). |
| Template | Default template for new imported signatures. |

Re-import behaviour:

* Imported signatures are marked `source = ldap` and remember the directory's unique ID (or the DN if the ID attribute is empty). Importing again **updates** them instead of creating duplicates; unchanged entries are reported as *Unchanged*.
* Signatures that were created manually or by CSV import are **never modified**.
* Signatures are never deleted by the import.
* At most 5000 directory entries are read per run; a notice is shown if the result was truncated (narrow the filter or base DN).

Safety rules built into the importer:

* The target of a signature is always an existing, active user; directory data can never create users or change roles.
* Changing the server, port, encryption, certificate check, CA file or bind account requires typing the bind password again (the stored password is never carried over to another server). This also stops a technician from redirecting the service account to a server of their own.
* Names, emails and phone numbers are validated; invalid values are dropped or the entry is skipped with a reason. Duplicate directory entries (same ID or same email) are skipped.
* The preview plan is stored server side (random token, bound to the administrator, 30 minutes); the apply step re-checks everything inside a transaction.
* Paged search, referrals disabled, binary attributes are never interpreted as text.

If the PHP `ldap` extension is missing, the page shows a notice; the settings can still be edited.

**Delete LDAP configuration:** the button next to *Preview import* deletes all LDAP settings - server, service account and its encrypted password, filter, attribute mapping and import defaults - and returns the page to its defaults (after a confirmation). Open previews are deleted too. Imported signatures are kept. The action is written to the audit log.

### Scheduled LDAP import (2.1)

Under **System → Settings → Scheduled LDAP import** (administrators) the same import runs on its own,
with the connection and attribute mapping of the LDAP Import page. A cron job calls
`tools/ldap_sync.php`; the import runs when the schedule is switched on and the chosen interval has
passed.

| Option | Notes |
|--------|-------|
| Run automatically | Off by default. Can only be switched on when the LDAP connection is saved. |
| Interval | Every hour, every 6 / 12 hours, once a day, once a week. |
| Assign signatures to | *Automatically by email address* (each signature goes to the active user with the same address) or one user. |
| Template for new signatures | Template of newly created signatures; existing ones keep theirs. |
| Import new directory entries automatically | On: new people get a signature. Off: only signatures that were already imported are updated. |
| Deactivate signatures of entries that left the directory | Off by default. Such signatures are **deactivated, never deleted**, and switched on again when the entry comes back. Signatures switched off by hand stay off. |
| Safety brake | Off, 10, 20 (default), 30 or 50 %. If one run would create, update or deactivate more signatures than this share of the existing directory signatures - typical for a wrong filter or attribute mapping - **nothing is written** and the run is reported as blocked. Counted are new signatures, real updates, deactivations of people who left and of duplicates; only adding the directory ID to signatures from old imports does not count. Applies from 10 directory signatures on. |

**Administrator approval:** technicians may edit the LDAP settings, but the schedule only follows
settings an administrator approved. Saving the schedule (or the LDAP settings as an administrator)
approves the current connection, filter and attribute mapping. If a technician changes them later,
the schedule is **paused** - no run writes anything, the Settings page and the system status say so -
until an administrator checks them and saves the schedule again. Changing only the bind password
does not pause it.

Always true: entries **without an email address are ignored**; only signatures with `source = ldap`
are changed (manual and CSV signatures never - except that the [duplicate rule](#email-addresses-in-signatures-211)
deactivates an older signature with the same address when a new one is imported; a returning entry
whose address is meanwhile used by another active signature is not switched on again); **no user accounts** are created or changed; an empty
directory result or a result cut off at 5000 entries never deactivates anything; one run at a time;
the whole run is one database transaction. Every run is written to the audit log
(`LDAP_SCHEDULE_RUN`, `..._BLOCKED`, `..._FAILED`) and shown on the Settings page with its numbers;
the **system status** warns when a run failed, was blocked or did not happen for a long time
(cron job missing). *Preview (writes nothing)* shows what a run would change, *Run now* starts one by
hand, and after a blocked run *Run anyway* writes once despite the brake.

Cron job, as the web server user (example for `/etc/cron.d/subsignature`):

```
0,15,30,45 * * * * www-data php /var/www/subsignature/tools/ldap_sync.php --quiet
```

```bash
php tools/ldap_sync.php --dry-run                 # show what would change, write nothing
php tools/ldap_sync.php --now                     # run now, even if the interval has not passed
php tools/ldap_sync.php --now --ignore-brake      # write even if the safety brake would stop it
```

With `--quiet` the script prints only when a run failed or was blocked, so cron mails arrive only
then. The script refuses to run as **root** or as a user that does not own the database (run it as
the web server user, e.g. `sudo -u www-data`). Exit code 0 = fine or nothing to do, 1 = failed or
blocked, 2 = not possible (switched off, no `ldap` extension, not configured, settings not approved,
another run active, wrong system user). Deleting the LDAP configuration also switches the schedule
off.

## Email addresses in signatures (2.1.1)

The address of a signature decides where it ends up: the Gmail connector and the HCL Domino agent
install, per address, the newest **active** signature. Two rules under **System → Settings →
Company → Email addresses in signatures** protect this:

| Setting | Notes |
|---------|-------|
| Users may only use the email address of their own account | **On by default.** A user (role *User*) can only use the address of the own account - in the generator (the field shows it read-only), when editing, when switching a signature on and in the own CSV import. Technicians and administrators may use any address, also in their imports. While it is on, users cannot change their account address in *My Profile* (administrators can). Without the rule a user could put a signature on another person's mailbox. |
| When an address is already used by an active signature | **Deactivate older signatures** (default, only the newest stays active) or **Only warn**. Applies when a signature is created, imported (CSV, LDAP, scheduled LDAP), edited to a new address or switched on. The older ones are deactivated, never deleted; the message says how many. CSV and LDAP previews show the affected rows before anything is written; in a CSV file with an address twice the last row stays active. Choose *Only warn* if people keep several signatures per address on purpose (e.g. one per template for the desktop agent with `<template>`). |

Addresses are compared without regard to upper/lower case. Existing data is not changed by the
upgrade: **All Signatures** has the filters *Duplicate addresses* and *Another person's address*,
and the **system status** shows how many there are, so they can be checked by hand. Deactivations
by the rule are written to the audit log (`SIGNATURE_DUPLICATES_DEACTIVATED`), changes of the two
settings too (`ADDRESS_RULES_CHANGED`).

## All Signatures overview

**All Signatures** (sidebar) lists signatures and combines the following filters; the state is kept in the URL, in the infinite scroll and after every action:

| Filter | Notes |
|--------|-------|
| Search | Name, email or role. |
| User | Administrators and technicians see *All Users* by default and can narrow the list to one user (their own entry is marked *(me)*); normal users only ever see their own signatures. |
| Template | Lists the templates that are actually used, with a count. A click on the template badge of a signature filters by it. |
| Tag | A tag, *All tags* or *Without tag*. |
| Source | Manual, CSV import or LDAP import (the badge on each signature is clickable too). |
| Status | Active and inactive, *Active only*, *Inactive only*, *Duplicate addresses* (active signatures whose address another active signature uses) and, for administrators and technicians, *Another person's address* (active signatures of users with an address that is not their own) - all with counts. |
| Sort | Newest / oldest first, name, email or template. |

**Tags** are coloured labels (for example `Sales`, `Management`, `To review`) that administrators and technicians create under *Manage tags* (1-32 characters, 8 colours, max. 100 tags). Select signatures, choose a tag and click *Add tag* / *Remove tag*. Normal users see the tags of their own signatures read-only. Deleting a tag removes it from all signatures; the signatures stay.

**Active / inactive:** the switch on each signature (or *Activate* / *Deactivate* for the selected ones) marks a signature inactive. It keeps all its data and can be activated again at any time, but the API no longer hands it to the agents and the Gmail connector skips it; the badge shows *Inactive - not synced*. What is already installed on a computer, in a Notes mail file or in Gmail is left as it is. Activating it again makes every client install it on its next run. Users can switch their own signatures, administrators and technicians any signature.

**Bulk actions** on the selected signatures: *Send*, *Delete*, *Change template*, *Activate* / *Deactivate* (administrators and technicians for any signature, users for their own), *Add tag* / *Remove tag* (administrators and technicians). *Delete All* removes exactly the signatures the current filter shows; the server checks that the number you confirmed still matches the list, and without a user selection or filter the confirmation says explicitly that it means the signatures of **all users**.

**Show all signatures:** the button above the list opens the signatures one at a time in a large preview - like browsing pictures: an arrow on each side (or the left / right arrow keys, Home / End, Esc to close) goes to the previous / next signature. It follows the list exactly: current user selection, search, filters and sort order, also for signatures not yet loaded by scrolling. Below the signature you see name, owner, sync status (click for details), tags, role, email, template and source, plus *Copy signature* and *Download*; the *Desktop / Mobile* switch shows it at the width of a phone screen. The preview button (eye) of a row opens the same view at that signature. The preview is sandboxed (no scripts), and users only ever browse their own signatures.

**Editing a single signature:** the pencil icon on a signature opens an edit dialog (name, role, email, phone, mobile, the free field, template; administrators and technicians can also change its tags there). Users may edit their own signatures, administrators and technicians any signature within their scope - the same ownership rule enforced everywhere else applies on the actual save, not only in the form that is shown. Editing an **LDAP-sourced** signature shows a warning that the next LDAP re-import will overwrite manual changes.

**Sync status:** each signature carries a coloured badge showing whether the desktop agents have the current version. Every agent installation (device) that applied the signature is tracked on its own:

| Badge | Meaning |
|-------|---------|
| Grey - *Never synced* | No device has reported this signature. |
| Green - *Up to date* / *2/2 up to date* | Every device has applied the current version and reported within the freshness window. |
| Yellow - *Out of date* / *1/3 up to date* | At least one device still has an older version, has not reported for a while (*No recent sync*) or reported a warning. |
| Red | At least one device reported an error applying it. |

"Current version" means the exact HTML the API serves right now: as soon as you edit a signature - or its template, or the company details - every device turns **Out of date** until its next agent run fetches and applies the new version, then it turns green again. With one device the badge names its state, with several it counts them (*2/3 up to date*).

Hover over the badge for a summary, or click it for a list of all devices with their state, last report time, agent version and message. Two settings under **System → Settings**: the freshness window (default 6 hours) and after how many days a silent device is forgotten (default 30, e.g. a replaced laptop). Only agents with a token that has the `status:write` scope report - see below.

## API for the desktop agent

A **Go** agent for **Windows and Linux** (already built, see `subsignature-agent/` in the repository) fetches signatures from the server, installs them in Outlook and Thunderbird, and reports back whether each install succeeded. The server side:

* Create a token under **Distribution → API Tokens** with the scopes it needs: `signatures:read` to fetch signatures, `status:write` to push sync status (a token can have either, both, or be revoked independently of others). Optional expiry, revocable, only the hash is stored.
* `GET /api/v1/signatures` returns rendered, sanitized HTML plus the raw fields (since 2.0 also `mobile`, `custom` and `active`), a plain-text variant and a hash for change detection; filters `username`, `email`, `updated_since`, paging.
* **Inactive signatures** (2.0) are left out of every answer by default, so every client - also agents written before 2.0 - stops installing them. A client that understands them asks with `include_inactive=1` and gets them marked `"active": false` (the Domino agent 0.6.0 does this and leaves those mail files untouched). Older clients see an inactive signature like a deleted one: the desktop agent keeps the installed signature; the Domino agent 0.5.3 applies its `on_deleted` setting (default `keep`).
* `POST /api/v1/status` lets the agent report per signature `ok`/`warn`/`error` plus the version it applied (`html_sha256`), per device (feeding the sync-status badge above) - a narrow write that can only store status rows, never signature content, and needs its own scope so a read-only token cannot be used to fake a status report.
* HTTPS only, rate limited (separate limits for reading and for status reports), no session or cookie involved.
* `GET /api/v1/signatures?images=meta|inline` and `GET /api/v1/images/{sha256}` deliver the images of a signature Base64-encoded, for clients that cannot download images themselves (e.g. HCL Notes/Domino). Images from **Design -> Images** are always available; images on other servers only from hosts that the administrator lists under **System -> Settings -> Image hosts for embedding** (https only, private and reserved addresses are refused).
* `GET /api/v1/signatures?notes=dxl` delivers each signature additionally as **HCL Notes rich text** (Domino XML) with the pictures embedded - ready to be imported into a Notes mail file's signature, where it keeps its tables, fonts, colours, links and pictures. The output is generated from scratch and checked against an allow-list, so it can never carry executable Notes content.
* Every request is visible under **System Logs -> API Requests** (since 1.8.0): result, endpoint, token, client, IP and duration - and for refused requests the exact reason (no token, unknown, revoked or expired token). The token itself is never stored. Configurable under **System -> Settings** (all requests / only errors / off, 1-365 days).

Full documentation with implementation notes for the agent: [docs/API.md](docs/API.md).

## HCL Notes / Domino

The **SubSignature agent for HCL Domino** (`subsignature-domino/`) brings the signatures into
**HCL Notes**. It is a LotusScript agent that runs on a Domino server, fetches the signatures with
`notes=dxl` and writes them into the users' mail files - as the native rich-text signature that
Notes uses for new mails, so tables, fonts, colours, links and pictures stay exactly as designed.

* **Safe to try:** the default mode `SHOW` is a dry run that only logs what would change; a single
  mailbox can be tested with `test_address`, and `limit` processes only the first N signatures.
* **Several mail servers:** either one central server writes the mail files of the others
  ("Trusted servers"), or the agent runs on every mail server for its own mail files.
* **Nightly or by hand:** scheduled agent, plus a small helper agent (`start-agent.lss`) to start
  a run from the Notes client.
* **Nothing is lost:** the previous signature is backed up and can be restored (`RESTORE`);
  what happens when a signature is deleted in SubSignature is configurable (keep / restore /
  remove). Unchanged signatures are not written again. Inactive signatures (SubSignature 2.0 with
  agent 0.6.0) are not written and their mail files stay exactly as they are.
* **Visible in SubSignature:** every mail server reports its result, shown as device
  *Domino <server>* in the sync-status badge.
* Requirements: tested on Domino 14.0 FP5 (Domino 12 or later is expected to work), SubSignature 1.8.0 or newer with the PHP
  `dom` extension. Setup, configuration and troubleshooting: [subsignature-domino/README.md](subsignature-domino/README.md).

## Gmail (Google Workspace)

**Distribution -> Gmail** (administrators only, beta) writes the SubSignature signatures into the
Gmail "send as" settings of your Google Workspace users through the **Gmail API**. The connector
is **off by default**; while it is off, SubSignature never contacts Google.

* **Setup:** a Google Cloud service account with **domain-wide delegation** for exactly one scope,
  `https://www.googleapis.com/auth/gmail.settings.basic`. Upload its JSON key (stored encrypted,
  never shown again), enter the allowed Workspace domain(s) and the public https address of
  SubSignature (Gmail loads pictures from there), switch it on. Step-by-step: [docs/GMAIL.md](docs/GMAIL.md).
* **What is written:** per address the newest **active** signature of an **active** user, only
  for the allowed domains, only when it changed since the last run.
* **Safe to try:** *Preview* shows what would happen without contacting Google; *Test connection*
  only reads the Gmail signature of one address; a run can be limited to one address.
* **Nothing is lost:** before the first change of a mailbox the signature found in Gmail is saved
  and can be put back (*Restore original*). Inactive or deleted signatures are left as they are.
* **Visible in SubSignature:** each mailbox appears as device *Gmail* in the sync-status badge.
* **Regular runs:** `php tools/gmail_sync.php --apply` (cron, as the web server user); without
  `--apply` it only reports.
* Only the two Google endpoints (token and Gmail API) are contacted, over HTTPS with certificate
  verification and without redirects. Only Google Workspace accounts are supported (not private
  gmail.com addresses). Pictures embedded in a template (`data:`) are left out - Gmail does not
  keep them; use pictures from *Design -> Images*.

## Microsoft 365 (Outlook on the web, new Outlook)

Outlook on the web and the new Outlook keep the signature in the Microsoft 365 mailbox.
**Today** SubSignature serves as the central template source for them:

* **Copy signature** (Generator, *My Signatures*, and the preview in All Signatures) copies the
  finished signature as formatted text - paste it in *Settings -> Mail -> Compose and reply ->
  Email signature*. Pictures stay linked to your SubSignature server.
* The rollout by email sends each user their signature.
* Classic Outlook for Windows is fully automatic with the desktop agent.

**Planned:** direct support through an Outlook add-in that inserts the current SubSignature
signature automatically when a new mail is written - in Outlook on the web, the new Outlook and
classic Outlook.

## Languages

The interface language is chosen in this order: the user's saved choice (cookie / profile), the browser's `Accept-Language` header, the default language set by the administrator (System -> Settings), English. Missing translations fall back to English, so a partly translated language never breaks a page. Arabic is rendered right-to-left.

Each language is a single file `public_html/lang/<code>.json` (`en`, `de`, `es`, `fr`, `it`, `pt`, `nl`, `pl`, `tr`, `ru`, `uk`, `ar`, `hi`, `id`, `zh`, `ja`, `ko` and `bs` = Bosanski). To add or improve a language see [docs/TRANSLATING.md](docs/TRANSLATING.md); a command line helper (`php tools/i18n.php`) creates, syncs and checks the files. The shipped translations are machine-quality and welcome a review by native speakers (pull requests are appreciated).

## Roles

| Area | Administrator | Technician | User |
|------|:---:|:---:|:---:|
| Generator, own signatures, own profile and password | yes | yes | yes |
| All Signatures of **all** users (filter, bulk actions, delete, change template), tags | yes | yes | own only |
| CSV import / export and ZIP download for any user | yes | yes | own only |
| Send signatures by email | yes | yes | no |
| Templates (editor, import, rename, default, delete), images, template backup | yes | yes | no |
| LDAP import (settings, preview, import) | yes | yes | no |
| Scheduled LDAP import (on / off, options, run now) | yes | **no** | no |
| API tokens | yes | yes | no |
| **Gmail connector** (key, domains, synchronisation, restore) | yes | **no** | no |
| **Users** (create, roles, passwords, activate, delete, other profiles) | yes | **no** | no |
| **Settings** (SMTP, company details, security settings, status) | yes | **no** | no |
| **System Logs** (audit log, mail log, login attempts, API requests) | yes | **no** | no |

* **Administrator:** everything. Creates users and assigns roles; the last active administrator can never be demoted, deactivated or deleted.
* **Technician:** runs the day-to-day tooling (templates, images, LDAP import, API tokens, rollout, all signatures) but cannot see or change users, roles, passwords, the system configuration or the logs. The role is assigned by an administrator under *Users -> Change role* or when creating a user; self-registration always creates a normal user.
* **Self-registration** is off by default (since 1.9.0): accounts are created by an administrator. It can be switched on under *System -> Settings*; the login page only shows the sign-up link while it is on.
* **User:** generates and manages their own signatures from the available templates, imports/exports their own data.

Rights are enforced on the server for every page and every action (not only by hiding menu entries); the role is re-read from the database on every request, so a change takes effect immediately. A technician who opens an administrator page is redirected and the attempt is written to the audit log.

## Security

An overview of the protections and the results of the security review is in [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md). Highlights:

* All state-changing actions use POST with a CSRF token; no destructive GET requests.
* Strict Content-Security-Policy, `X-Frame-Options: DENY`, `nosniff`, HSTS on HTTPS; the template preview is sandboxed.
* Sessions: private session directory, `HttpOnly`, `SameSite=Strict`, `Secure` on HTTPS, ID regeneration on login, idle timeout (15 min) and absolute lifetime (8 h); role and active flag are re-checked in the database on every request; a password change signs out all other sessions.
* Login throttling per IP and per username (database backed), equalized timing for unknown users; self-registration is off by default, and new usernames and email addresses must be unique regardless of upper/lower case.
* Requests an anonymous client can repeat at will (invalid CSRF token, blocked login, unknown API endpoint) are logged at most once per minute per address, so the logs cannot be flooded.
* Passwords hashed with bcrypt, a password policy is enforced everywhere.
* Role-based access control (administrator / technician / user) enforced server-side on every page and action; privileged areas (users, system configuration, logs) are administrator-only.
* Users can only use the email address of their own account in signatures (2.1.1, setting), so nobody can put a signature on another person's mailbox through the Gmail connector or the Domino agent.
* All output is escaped; template HTML is sanitized on the server (tokenizer based, attributes are rebuilt, URL schemes are allow-listed) and in the browser.
* SMTP and LDAP passwords are encrypted at rest (libsodium or AES-GCM).
* CSV export neutralizes spreadsheet formulas; CSV import is size- and row-limited.
* Audit log of security-relevant events and a log of all API requests, both with retention.
* No external requests: no CDNs, external fonts, analytics or telemetry; all assets are hosted locally and the CSP only allows the application's own scripts, styles and fonts. Since 2.0 pictures too: the browser only loads them from the server itself and from the hosts listed under *Image hosts for embedding* - the same list the server uses.
* Outbound connections of the server: SMTP and LDAP (as configured), pictures from the allowed image hosts, and - only when switched on - the Gmail API (two fixed Google endpoints). Nothing else.

### Hardening checklist

* Serve the application over HTTPS only and set `FORCE_HTTPS` if you terminate TLS yourself.
* Keep `private_data/` outside the document root.
* Run PHP with `expose_php=Off`, `display_errors=Off`, `session.use_strict_mode=1`.
* Restrict access to the admin pages by network (VPN / IP allow list) if possible.
* Give the **technician** role only to people you trust with template editing, LDAP import settings and API tokens; a technician can write templates that every user sees, and can create tokens that read all signatures.
* Use a dedicated read-only LDAP service account and LDAPS with certificate verification.
* Nginx: deny `/includes/`, `/templates/`, `/lang/`, dotfiles and `*.db|*.log|*.key`; forward the `Authorization` header (`fastcgi_param HTTP_AUTHORIZATION $http_authorization;`); route `/api/v1/*` to `api/v1/index.php`; send `Cache-Control: no-cache` for `*.css` and `*.js` (the Apache `.htaccess` does this already).
* Report vulnerabilities privately (GitHub security advisories) instead of opening a public issue.

## Credits & Third-Party Assets

* **Jodit Editor** (MIT): WYSIWYG editor for template creation.
* **Ace Editor** (BSD-3-Clause): standalone code editor written in JavaScript.
* **Font Awesome Free** (Icons CC BY 4.0, Fonts SIL OFL 1.1, Code MIT): UI icons, hosted locally.
* **PHPMailer** (LGPL-2.1): sending e-mails via SMTP.

## FAQ

**How do I deploy email signatures to Outlook centrally?**
Create the signatures in SubSignature (by hand, CSV or LDAP / Active Directory import), create an
API token, and install the SubSignature agent on the Windows clients. The agent writes the
signature into the Outlook profile, sets it as the default for new messages and replies, and
updates it automatically whenever you change the signature, its template or the company details.

**Does SubSignature work with Thunderbird?**
Yes. The same agent installs signatures in Thunderbird on **Windows and Linux** (per identity,
matched by email address).

**What about the new Outlook and Outlook on the web (Microsoft 365)?**
Use SubSignature as the central template source: *Copy signature* copies the finished signature,
which is pasted in the signature settings of Outlook on the web or the new Outlook (or users get
it by email from the rollout function). Classic Outlook for Windows is updated automatically by
the agent. Direct support through an Outlook add-in is planned. See
[Microsoft 365](#microsoft-365-outlook-on-the-web-new-outlook).

**Does SubSignature work with Gmail?**
Yes, with Google Workspace (beta in 2.0): the Gmail connector writes the signatures into the
users' Gmail settings. See [Gmail](#gmail-google-workspace).

**Is SubSignature free?**
Yes. It is open source under the MIT license, with no paid tier and no usage limits.

**Do I need a database server?**
No. SubSignature uses SQLite: a single file in the `private_data/` directory.

**Can I import signatures from Active Directory or LDAP?**
Yes, with a preview in which you choose the entries, the target user, the template and an optional
tag - or automatically on a schedule (cron). The import only creates signatures; it never creates
accounts or allows LDAP logins.

**Does SubSignature work with HCL Notes?**
Yes. The SubSignature agent for HCL Domino writes the signatures into the Notes mail files as
native rich text, including pictures and tables. See [HCL Notes / Domino](#hcl-notes--domino).

**Does SubSignature send data to third parties?**
No. There are no CDNs, external fonts, analytics or telemetry; all assets are served by your own
server. Since 2.0 the browser only shows pictures from your server and from hosts you allowed.
The only outside service SubSignature can talk to is Google's Gmail API, and only when you switch
the Gmail connector on.

**Which languages are available?**
18 interface languages, including right-to-left Arabic. See [Languages](#languages).

## Roadmap

* Outlook add-in for Microsoft 365 (Outlook on the web, new Outlook, classic Outlook): inserts
  the current signature automatically.
* macOS support for the desktop agent (currently Windows and Linux; see `subsignature-agent/`).

## Contributing

Contributions are welcome! If you find a bug, please open an issue. If you find this project
useful, please give it a **star** ⭐ - it helps others find it.

Before you send a change, run the tests (plain PHP, no Composer needed):

```bash
php tests/run.php
```

GitHub runs them automatically on every push and pull request, together with a syntax check of
all PHP and JavaScript files, the translation check, the tests of the desktop agent and browser
tests that click through every page in all three roles (`tests/browser/`, on a copy of the
application). Details: [tests/README.md](tests/README.md).

## License

MIT, see [LICENSE](LICENSE).
