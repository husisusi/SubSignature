# Changelog

## 2.0.0-beta.4

Design only: no change to the database, the API, the clients or any permission.

### New
- **Grouped menu.** The sidebar is ordered by task: *Signatures* (Generator, All Signatures, Import & Export), *Design* (Templates, Images), *Distribution* (API Tokens, Gmail) and *System* (Users, Settings, System Logs). The 17 menu entries became 10, profile / password / about moved to the user menu; technicians and users see only their groups, as before.
- **Foldable groups.** A click on a group heading folds it away; the choice is remembered per browser. The group of the current page always opens. Screen readers are told the state (`aria-expanded`), the current page is marked (`aria-current`).
- **Tabs for pages that belong together.** *Templates*: Overview, Editor, Backup. *Import & Export*: CSV Import, LDAP Import (administrators and technicians), Export. The pages and their addresses stay the same - bookmarks keep working.
- **User menu** at the bottom of the sidebar: profile, change password, about, language, colour theme and sign out in one place. Closes with Escape or a click outside.
- **Narrow sidebar:** the button next to the version number reduces the sidebar to icons (with tooltips); remembered per browser. Between 769 and 1024 px wide the sidebar is narrow automatically, as before.
- **Phones:** a menu button opens the navigation (before, there was no menu on small screens). Pages with wide forms or tables no longer run off the screen.
- **Settings search** on *System -> Settings*: type a word (e.g. *smtp*, *ldap*, *required*) and jump straight to the setting - also to settings on other pages (LDAP, Gmail, API tokens, images, users). Quick links to the sections below the search box.

### Notes
- Without JavaScript everything stays reachable: all groups are open and the user menu is shown in the footer.
- Stored in the browser: only the layout (which groups are folded, narrow sidebar) - nothing about users or data. Unknown values are ignored.
- New files: `includes/sidebar.php` (sidebar and tabs for all pages), `js/nav.js`, `includes/settings_index.php`, `js/settings-search.js`. No external files, no inline scripts added.

## 2.0.0-beta.3

### Changed
- **LDAP import: nothing is selected in the preview any more** - the administrator ticks the entries to import (or uses *Select all* / *Only new and changed*). Before, all new and changed entries were preselected. *Select none* is now called *Deselect all*.
- **LDAP import: the confirmation shows the number** of signatures that will be imported, split into new, to update and unchanged - entries hidden by the filter are counted too, because they are imported as well. *Import selected* stays disabled while nothing is selected.
- All Signatures: the switch of an **inactive signature is red** (active stays green).

## 2.0.0-beta.2

### New
- **Hide when empty.** A line whose field is empty now disappears completely - label ("Tel:"), icon, separator and line break included. Two forms for every placeholder: text sections `{{#PHONE}}Tel: {{PHONE}}<br>{{/PHONE}}` (plus `{{^PHONE}}...{{/PHONE}}` as fallback) and the attribute `data-if-filled="PHONE"` / `data-if-empty` on whole elements such as table rows (several fields: `data-if-filled="PHONE MOBILE"`). Same result on the server and in every preview.
- **Template Editor:** *Hide when empty* tool (choose the field, then *Selected text* or *Whole line / table row*, or *Remove line rule*), a **Template check** that lists fields without a rule and adds the right rule with one click, and the preview switch *Optional fields empty*. Lines with a rule are outlined in the editor.
- **Optional job title and phone:** *Admin -> Configuration -> Company details -> Required fields*. Default unchanged (both required). Generator, edit dialog and CSV import (the columns `role` / `phone` become optional) follow the setting; required fields show sample text in the live preview, optional ones stay empty.
- **docs/TEMPLATES.md:** all placeholders, the rules with examples to copy (fallback, separators, table rows) and the things to know.

### Changed
- The shipped templates (Default, Pro, Modern, Compact, Minimal) hide empty job title, phone and mobile lines. With all fields filled their output is byte for byte the same as before - clients reinstall only signatures with empty fields.

## 2.0.0-beta.1

Beta of version 2. Please test before you use it in production; feedback is welcome.

### Highlights
- **Gmail / Google Workspace connector (beta).** *Admin -> Gmail* (administrators only) writes the signatures into the Gmail settings of your Workspace users through the Gmail API, with a service account and domain-wide delegation for exactly one scope (`gmail.settings.basic`). Off by default - while it is off, SubSignature never contacts Google. Allowed domains, *Preview* (computed locally), *Test connection* (read only), synchronisation for all or one address, backup and *Restore original* of the previous Gmail signature, command-line tool `tools/gmail_sync.php` for cron. Each mailbox appears as device *Gmail* in the sync-status badge. Setup: `docs/GMAIL.md`.
- **Active / inactive signatures.** All Signatures: a switch on every signature plus *Activate* / *Deactivate* for the selected ones, an *Inactive* badge and a status filter with counts. An inactive signature keeps all its data, but no client receives it any more - what is already installed stays as it is. **Compatible with existing clients:** the API leaves inactive signatures out by default (pre-2.0 clients simply stop installing them); new clients ask with `include_inactive=1` and get `"active": false`.
- **HCL Domino agent 0.6.0:** asks for inactive signatures and leaves their mail files exactly as they are (not handled as deleted, `on_deleted` does not apply). Works with older SubSignature servers too. Agent 0.5.3 keeps working with 2.0: for it an inactive signature looks deleted, so its `on_deleted` setting applies (default `keep` = the Notes signature stays).
- **Optional fields *Mobile* and a free field.** `{{MOBILE}}`, `{{MOBILE_CLEAN}}` (for `tel:` links) and `{{CUSTOM}}` - the administrator names the free field (e.g. department, pronouns) under *Admin -> Configuration -> Company details*. In the generator, the edit dialog, CSV import/export, LDAP import (`mobile` mapped by default, the free field optional) and the API. In the generator they sit in a folded *More fields* section, so the form stays short: it opens by itself when one of the fields has a value, shows what is filled in while closed, and hints when the selected template uses the fields.
- **Optional template lines:** `{{#MOBILE}}Mobile: {{MOBILE}}<br>{{/MOBILE}}` is only shown when the value is set, `{{^MOBILE}}...{{/MOBILE}}` only when it is empty - for every placeholder. Same result on the server and in the live preview. New buttons in the Template Editor.
- **Copy signature** (Generator, *My Signatures*, preview in All Signatures): copies the finished signature as formatted text for the signature settings of Outlook, Outlook on the web or Gmail - the way to use SubSignature as the template source for **Microsoft 365** today. Direct support through an Outlook add-in is planned.

### Changed
- **No pictures from other sites in the browser:** the Content-Security-Policy only allows pictures from the server itself, `data:`/`blob:` and the hosts listed under *Image hosts for embedding* (before: any https/http address). The same applies to the sandboxed template preview.
- The demo template (*Default*) no longer contains a hard-coded mobile number and web address: it shows the mobile line only when the signature has one and the company website from the configuration. Signatures with this template get a new HTML once (clients update them on their next run). The *Pro*, *Modern* and *Compact* templates got an optional mobile line - their output is unchanged while no mobile number is set.
- CSV export: new columns *Mobile*, *Custom*, *Active* at the end (the existing columns keep their position). CSV import accepts the optional columns `mobile` and `custom`.
- API: every signature carries `mobile`, `custom` and `active`; the `text` variant includes mobile and the free field.
- Documentation: Microsoft 365 (template source today, add-in planned), Gmail, inactive signatures, new placeholders.

### Security
- Review of all new code; see `docs/SECURITY_REVIEW.md` (section 2.0.0-beta.1). Gmail connector: only the two fixed Google endpoints, HTTPS with certificate verification, no redirects, size limits, key stored encrypted and never shown, the key file's own URLs ignored, administrators only, POST + CSRF, audit events `GMAIL_*`, lock against parallel runs.
- Activating / deactivating is limited to the user's own signatures (staff: all), checked in the `UPDATE` itself; audit events `SIGNATURE_ACTIVATED` / `SIGNATURE_DEACTIVATED`.

### Notes
- **Database:** schema version 10 is applied automatically on the first request (new columns `mobile`, `custom`, `is_active` - all existing signatures stay active - and the table `gmail_mailboxes`). Back up `private_data/` before updating.
- New PHP requirement only for Gmail: the `curl` and `openssl` extensions.
- Desktop agent unchanged (1.0.0-rc2). HCL Domino agent 0.6.0 (recommended, especially with `on_deleted = restore` or `remove`).
- All new interface texts translated into the 18 languages.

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
