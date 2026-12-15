# SubSignature - Security Review (release 1.5.0, updated up to 2.1.1)

The findings and role analysis below cover the code base as of 1.5.0. The 1.6.0 additions
(single-signature editing, the sync-status badge and its `POST /api/v1/status` endpoint,
multi-scope API tokens) and the 1.7.0 changes (per-device sync status with version
comparison) were reviewed separately; see "Findings addressed before the 1.6.0 / 1.7.0
release" and "Controls for the 1.6.0 / 1.7.0 features" further down, which extend rather
than replace the sections above them.

Scope: the complete PHP code base of the repository (`public_html/`, `private_data/`
layout, Apache configuration). Method: manual code review of every page, plus functional
checks of the fixes against a running instance (installer, login, CSRF behaviour, XSS
payloads, CSV import/export, token API) and unit tests of the LDAP importer with a
simulated directory.

Limits of this review: the LDAP client (`includes/LdapService.php`) was only syntax
checked because the `ldap` extension was not available in the test environment; the
import logic itself was tested with a fake directory. A penetration test with a real
browser matrix and a dependency audit of the bundled JavaScript libraries (Jodit, Ace) were
not part of this review.

## Findings in version 1.3.x and how they were resolved

| # | Severity | Finding | Resolution |
|---|----------|---------|------------|
| 1 | High | State-changing actions (delete one/all/selected signatures, activate/deactivate/promote/delete users, delete images/templates, template import) were reachable by **GET** links - CSRF by simply embedding an image or link. | All such actions are POST with a CSRF token (`requireCsrf()`, `js/post-action.js`). |
| 2 | High | Stored/reflected **XSS**: `?error=` / `?message=` parameters echoed into pages; signature data written into `innerHTML` (live preview, mail log stream); CSV import double-encoded values and previews trusted stored HTML. | Messages travel as session flash, never in URLs. Output uses `e()` everywhere; client side uses DOMParser-based `SafeHtml`; log lines use `textContent`; the stored template HTML is sanitized on the server before rendering. |
| 3 | High | Template HTML (admin-authored) was rendered unsanitized in every user's browser, and previews executed in the application origin. | `sanitizeTemplateHtml()` on save/import/render; preview and template loading are admin-only; previews run in a sandboxed iframe with a `sandbox` CSP. |
| 4 | High | SMTP password stored in plain text in the settings table. | Encrypted with libsodium/AES-GCM (`private_data/secret.key`, mode 0600); legacy plain values are still readable and re-encrypted on the next save. The same mechanism protects the LDAP bind password. |
| 5 | Medium | Weak session handling: sessions in the shared temp directory, no idle timeout, role changes and deactivation only effective at next login, no invalidation after a password change. | Private session directory, strict cookie flags, idle (15 min) and absolute (8 h) timeout, role/active re-read from the database per request, `pw_fp` password fingerprint ends other sessions on password change. |
| 6 | Medium | Brute-force protection kept in the session (bypassed by dropping cookies); user enumeration through timing and error texts. | Database backed throttling per IP and per username; dummy bcrypt verification for unknown users; the "deactivated" notice is shown only after a correct password. |
| 7 | Medium | No Content-Security-Policy; inconsistent headers. | Strict CSP on all pages (`'unsafe-eval'` only on the template editor, which needs it for the code editor), `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`, HSTS on HTTPS, `X-Powered-By` removed. |
| 8 | Medium | CSV export vulnerable to **formula injection** (`=`, `+`, `-`, `@` prefixes). CSV import without size limits. | `csvSafeCell()` neutralizes formula prefixes; import capped at 2 MB / 2000 rows with per-row validation inside one transaction. |
| 9 | Medium | Hard-coded privileged login name in `login.php`; open registration could not be disabled; registration rate limit counted page views. | Hard-coded login removed; `allow_registration` setting; creating accounts as admin requires an admin session; limit applies to POST only; password policy shared by all password forms. |
| 10 | Medium | Image upload relied on extension/MIME sent by the client; mail rollout could attach arbitrary paths. | Extension allow list plus content sniffing (`finfo`); file count/size caps; attachments restricted to `img/`. |
| 11 | Low | Legacy template handling: path checks by string comparison, `email_notification.html` listed as signature template. | Strict name validation (`isValidTemplateName`), `isPathInside()` via `realpath`, separate "editable" rule for the mail wrapper. |
| 12 | Low | Audit trail gaps and unbounded log growth. | Security events for admin actions, imports, token handling; retention via `LOG_RETENTION_DAYS`. |
| 13 | Low | `htmlspecialchars()` without flags (does not escape `'` on PHP < 8.1) in attributes. | Replaced by `e()` (`ENT_QUOTES | ENT_SUBSTITUTE`, UTF-8) everywhere. |
| 14 | Low | Several bugs: deactivated-account message never matched, administrator label shown to normal users, `{{PHONE_CLEAN}}` not replaced in downloads/mails. | Fixed. |

## Roles: administrator, technician, user (1.5.0)

The technician may use everything except **Users**, **System Configuration** and **System Logs**. Because that is a
partly trusted role, the review looked at how a technician could reach administrator rights, and closed these paths:

| Path | Control |
|------|---------|
| Direct URL / crafted POST to Users, System Configuration, System Logs, other users' profiles, user creation | `requireAdmin()` (server side, role re-read from the database per request); `isAdmin()` is true for administrators only. A technician is redirected and an `UNAUTHORIZED_ACCESS` event is logged. |
| Giving oneself or someone else a role | Only `admin_users.php` / `register.php?admin=1` (administrator only) write roles; the value is checked against a whitelist (`user`, `technician`, `admin`); public registration always creates `user`. Role changes are audit-logged. |
| Locking everybody out / removing the last administrator | Demote / deactivate / delete of an administrator only succeeds while another active administrator exists (inside the SQL statement, atomic). Own account cannot be changed on that page. |
| LDAP settings: redirecting the stored bind password to a rogue server or weakening certificate checks | Changing host, port, encryption, certificate verification, CA file or bind DN requires the bind password to be typed again (`LdapConfig::fromInput`); test / preview use the stored configuration only. The import cannot create users or roles. |
| Stored XSS through templates (a technician writes a template that an administrator opens) | `sanitizeTemplateHtml()` (tokenizer based, attribute rebuild, URL allow-list, raw-text/foreign elements removed, fail closed) on save, import, preview, send and render, plus the DOM based sanitizer in the browser; standalone previews run under a `sandbox` CSP, modal previews in `sandbox=""` iframes. 100+ attack strings (event handlers with odd separators, entity-encoded schemes, comment and raw-text tricks, SVG/MathML mutation vectors) were checked in a real browser: no script executes, output is idempotent. |
| Template or image upload leading to code execution | Template names are validated (`signature_*.html`), content with `<?` is refused, images are limited to JPG/PNG/GIF/WEBP with content sniffing and re-named files; no SVG, no PHP. |
| API tokens | A technician can grant a token `signatures:read` and/or `status:write`. `signatures:read` gives no additional data (a technician can already read all signatures); `status:write` only ever lets a request overwrite the four sync-status columns of a signature row that already exists - never its content, never other tables. Tokens are hashed, shown once, revocable and every creation / revocation / scope choice is audit-logged. |
| Reading logs / users to cover tracks or find targets | Not reachable: logs, users and system configuration (SMTP, security settings) are administrator-only. The user drop-down in All Signatures lists usernames, which is needed to manage signatures. |

Remaining trust assumption: a technician can change templates that all users see and can read every signature. Assign the
role only to people who are allowed to do that. Their actions (template changes, imports, token handling, LDAP settings,
bulk deletes) are written to the audit log, which only administrators can read.

## Controls for the new features

**LDAP import**

* Import only - no code path authenticates against the directory.
* TLS certificate verification is on by default; LDAPS/STARTTLS; bind with an empty password is refused (it would be an anonymous bind).
* Attribute names and the filter are validated before use; the filter is a configuration value controlled by administrators, not by users.
* The import creates **signatures only** - never users, roles or passwords. A signature is assigned only to an existing, active user (chosen by the administrator or matched by email); only signatures with `source = 'ldap'` are ever updated, manually created signatures are never touched.
* Preview/apply separation: the plan is stored server side (private temp directory, random token, bound to the admin, 30 min lifetime); the selection is validated against the stored plan (only validated directory rows can be selected) and re-evaluated inside a transaction at apply time.
* All directory values are validated and escaped on output like any other input.

**All Signatures (filters, tags, bulk actions)**

* Every filter value is validated (whitelists for sort, source and colour, numeric tag id, length-limited text) and only bound as a prepared-statement parameter; the sort clause comes from a fixed map, never from user text.
* Normal users are always scoped to their own `user_id` on the server, whatever `user_id` says in the URL; bulk delete / template change add `AND user_id = ?` for them.
* Creating, deleting and assigning tags is limited to administrators and technicians (403 for others), POST + CSRF; tag names are restricted to letters, digits, spaces and `. _ - / &`, unique case-insensitively, and escaped on output. Colours are keys that map to CSS classes - no user-controlled CSS.
* "Delete All" uses the same WHERE clause as the list, so it removes exactly what is shown; destructive admin actions are audit-logged.
* Template changes only accept names of existing template files (no path input).
* The tag option of the CSV and LDAP import is restricted to administrators and technicians on the server too (ignored for everybody else); a new tag name goes through the same validation, the tag is created inside the import transaction (CSV) or right before it (LDAP), and the tag id is always bound as a parameter.

**Token API**

* 256-bit random tokens, stored as SHA-256 only, shown once, optional expiry, revocable.
* HTTPS enforced, read-only scope, per-IP failure throttling and per-token rate limit, no cookies/session, restrictive headers and a `default-src 'none'` CSP.
* Responses contain rendered, sanitized HTML; only active users' signatures are exposed.

## Findings addressed before the 1.6.0 release

| # | Severity | Finding | Resolution |
|---|----------|---------|------------|
| 15 | Medium | The new single-signature edit (`update_one`) checked ownership with a separate `SELECT` before the `UPDATE`, the same pattern used elsewhere in the code base - but, unlike `delete_one`, the `UPDATE` statement itself did not repeat the `user_id` condition, leaving a (narrow, same-request) window between check and act. | The `UPDATE` now carries `AND user_id = :uid` directly (when the request is scoped to one user), matching `delete_one`; a post-update `$db->changes() === 0` check rolls the transaction back and reports "not found" instead of silently succeeding on zero rows. |

## Findings addressed in 1.7.0

| # | Severity | Finding | Resolution |
|---|----------|---------|------------|
| 16 | Low (availability) | 1.6.0's API Tokens page called the HTML translation helper `eth()` without its parameter array; the resulting `ArgumentCountError` reached the global exception handler, which aborts the page ("An internal error occurred") - the token list and its revoke/delete buttons were no longer reachable. No data exposure. | The call uses `et()`; `eth()` now defaults its parameters to `[]`, so the same mistake elsewhere degrades to plain escaped text instead of aborting the page. |
| 17 | Low (resource use) | With per-device status rows, a holder of a `status:write` token could invent unlimited `device_id` values and grow the status table without bound. | At most 25 devices are kept per signature (the most recently reporting ones); devices silent for longer than the retention setting (default 30 days, 1-365) are deleted on every status report and with the regular log cleanup. |

## Controls for the 1.6.0 features

**Single-signature edit (`update_one`)**

* Same role scoping as the rest of All Signatures: normal users can only edit their own signature; the owner is re-verified on the actual write (see finding 15), not only in the form shown to the user.
* Tag assignment on edit is restricted to administrators and technicians on the server, independent of whether the field is shown in the form; tag ids are validated against `signature_tags` before being written.
* Editing an LDAP-sourced signature is allowed (it is still the administrator's/technician's/user's own row) but the UI warns that a future LDAP re-import overwrites manual changes - the import logic itself is unchanged and still only updates rows with `source = 'ldap'`.
* POST + CSRF like every other state-changing action here; validation (name/role/email/phone format and length) reuses the same `validateSignatureFields()` as signature creation.

**Sync-status badge and `POST /api/v1/status`**

* The endpoint needs its own `status:write` scope, separate from `signatures:read` - a token leaked from an agent's config can be scoped to read-only or status-only, never both by default, so a compromised read token cannot inject fake status and a compromised status token cannot read signature content.
* The write is narrow by construction: the `UPSERT` only ever targets the status table (`signature_device_status` since 1.7.0: `status`, `message`, `agent_version`, `html_sha256`, `synced_at` per `signature_id` + `device_id`) for a `signature_id` that already exists in `user_signatures` (the `SELECT ... WHERE id = :id` source produces no row otherwise); it cannot create, rename or change the content of a signature.
* All fields are validated server-side (length caps, character allow-lists, `status` restricted to `ok`/`warn`/`error`, at most 200 items and 64 KiB per request) before anything is written; `device_id`/`agent_version` are free text shown only in an admin tooltip, escaped on output like any other field, and never trusted for authentication.
* The timestamp (`synced_at`) is set by the server (`datetime('now')`), not taken from the request - an agent (or an attacker replaying a captured request) cannot backdate or future-date a status report.
* The endpoint has its own, smaller rate-limit bucket (120/min per token) so it cannot be starved by - or starve - ordinary read traffic from the same rollout.
* The admin-configurable freshness window (`status_freshness_hours`, used only to colour the badge) is validated and clamped server-side (1-168) in `admin_config.php`; an out-of-range value cannot be stored.

## Controls for the 1.7.0 features

**Per-device status and version comparison**

* The reported `html_sha256` must be exactly 64 hex characters; it is only ever compared (`hash_equals`) with the server's own hash of the current HTML and shown as "up to date"/"out of date". A forged value can at worst make a badge wrong - which a `status:write` token could already do - it never influences what any client receives.
* "Out of date" is computed from the server's rendered HTML (`renderStoredSignature()` - the same function the API uses), so template and company-detail changes are detected without trusting the client.
* The sync-details dialog builds its table with `textContent` from a JSON block (`JSON_HEX_TAG|APOS|QUOT|AMP`), so device ids and messages from agents cannot inject markup; the tooltip text goes through `e()`.
* The device retention setting (`status_device_retention_days`) is validated and clamped server-side (1-365).
* Migration from 1.6.0 copies the old one-row-per-signature table into the new per-device table inside the migration transaction and then drops it.

## Controls for the 1.8.0 features

**API request log (System Logs -> API Requests)**

* Written in exactly one place (`apiRespond()`), so every response - successful or refused - is logged the same way; logging is best effort and can never fail or change a response.
* The bearer token is never stored. Rows contain the token's ID and a snapshot of its label; for refused requests the exact internal reason (`token_missing`, `token_unknown`, `token_revoked`, `token_expired`) is logged while the client still only receives the generic `unauthorized` - the log helps the administrator without telling an attacker whether a guessed token exists.
* Only the path and the known query parameters (`username`, `email`, `updated_since`, `limit`, `offset`, `images`, `notes`, values shortened to 64 characters) are recorded; every text field is cleaned and length-capped before it is stored and escaped on output.
* Flooding: a blocked address (too many invalid tokens) or a throttled token is recorded at most once per minute and reason; rows older than the retention setting (1-365 days, default 30) are pruned on about 1 % of API requests and with the regular log cleanup; a hard cap keeps at most 200,000 rows. Logging can be limited to errors or switched off.
* The page is administrator-only like the rest of System Logs; the client overview groups by device/User-Agent, token and address only.

**Embedded images (`images=meta|inline`, `GET /api/v1/images/{sha256}`)**

This is the only place where the server makes outgoing HTTP requests on behalf of an API client, so it is built against server-side request forgery (SSRF):

* Image URLs come only from the rendered (sanitised) signature HTML, i.e. from templates that administrators and technicians maintain - an API client cannot pass a URL.
* Remote images are fetched only from host names that an administrator listed (setting `image_embed_hosts`, empty by default; IP literals, ports, wildcards and user names are rejected; every change is in the audit log), only over https (`CURLPROTO_HTTPS`), with certificate verification, without redirects and without a proxy.
* Every address the host name resolves to (A and AAAA) must be public; loopback, private, link-local, carrier-grade NAT, multicast, documentation, IPv4-mapped and reserved ranges are refused. The checked address is pinned for the connection (`CURLOPT_RESOLVE`), so a DNS answer cannot change between the check and the request (DNS rebinding).
* Timeouts (3 s connect, 8 s total), a 1 MiB size limit enforced while downloading, at most 3 new downloads per request and a cache (24 h; failures 10 min) bound the work an API client can cause.
* Only PNG, JPEG and GIF are delivered, detected from the bytes (the remote Content-Type is ignored); SVG and anything else is never delivered.
* Local images are read only from the image folder (`realpath` check against `img/`, no `..`, no encoded NUL, image extensions only); `GET /images/{sha256}` serves only images that passed these checks and were referenced by a signature.
* The `X-SubSignature-Device` header is validated (same rule as `device_id`) and only written to the API log.

**HCL Notes rich text (`notes=dxl`)**

DXL can describe executable Notes content (formulas, LotusScript in buttons and hotspots, fields, references to other databases), so this output is treated as a security boundary towards the Domino side:

* The DXL is generated from scratch from the sanitised HTML (parsed with PHP DOM, `LIBXML_NONET`, non-ASCII passed as numeric references); no part of the input is copied as markup. Element names are fixed in the code; every text and attribute value is escaped (`htmlspecialchars` with `ENT_XML1`) after removing characters XML does not allow; colours are normalised to `#rrggbb`, sizes to numbers, font names to letters, digits, space, `. _ -`; links only for `http(s)://host`, `mailto:` and `tel:` without spaces, quotes or angle brackets - anything else is plain text.
* Before it is returned, every result is checked (`notesDxlSelfCheck()`): only the elements `richtext pardef par run font break tab picture png gif jpeg notesbitmap urllink table tablecolumn tablerow tablecell border horizrule`, no comments, processing instructions, CDATA or DOCTYPE, no entity references beyond the five predefined ones, only allowed link schemes, and the whole result must parse as XML. A failing check returns `conversion_failed`, never the DXL.
* Pictures are taken only through `resolveSignatureImage()` (the SSRF-protected path above), must be PNG, JPEG or GIF by content and readable by `getimagesizefromstring()`; at most 3 MiB of pictures and 4 MiB of DXL per signature, 20 signatures per page.
* Bounded work: nested tables beyond 5 levels are flattened, spans are clamped to 20, table widths to 900 px.
* The response is pure ASCII and carries the exact length (`dxl_length`) and SHA-256, so the Domino agent can detect truncation or character conversion; the agent runs the same allow-list check before it imports and imports only into a temporary document of its own database first.

**Signature viewer (All Signatures -> Show all signatures, preview button of a row)**

* One signature per request (`all_signatures.php?viewer=1&pos=N` or `&id=N`, read-only GET, login required). The query reuses the list's own WHERE clause and whitelisted sort order, so the viewer reaches exactly the signatures the list shows: users only their own (a `user_id` parameter is ignored for them), administrators and technicians the selected user or everyone, narrowed by the filters. An ID outside that scope answers `404 not_found` exactly like a deleted signature, so the answer reveals nothing about other users' data.
* Input: `id` must be a positive integer (else `400`), `pos` is cast to an integer and must lie inside the list; all values are bound as parameters.
* Output: `Content-Type: application/json`, `nosniff`, `no-store`; encoded with `JSON_HEX_TAG|AMP|APOS|QUOT`, so the body contains no literal `<`, `>`, `&` or quotes. The signature HTML is the same sanitised rendering used for download and API (`renderStoredSignature()`), sanitised again in the browser (`SafeHtml.sanitize`) and shown only in an `<iframe sandbox="">` (no scripts, forms, popups or top navigation, opaque origin, `referrerpolicy="no-referrer"`). Every other value is inserted with `textContent`; CSS classes are built only from allow-listed values (sync level, tag colour). The script's settings come from a `<script type="application/json">` block, never from executable code.
* The endpoint is relative to the page's own address (works with and without the pretty URLs of `.htaccess`) and must resolve to the same origin. Only a JSON answer is used; an HTML answer after a redirect to the login page (ended session) shows a message instead of being rendered. At most 15 signatures are kept in memory; only the newest request may update the view.
* `download.php`: administrators and technicians may download every signature (their scope in All Signatures), users still only their own - unchanged IDOR protection for users.

**Unified messages**

* `alertBox()` escapes the message text (`e()` + `nl2br`); the only variant that accepts markup (`alertBoxHtml()`) is called with fixed, translated text and escaped values only. Browser-side messages (`js/alerts.js`) are inserted with `textContent`, never as HTML.

**No external requests**

* All scripts, styles and fonts are served from the application itself; the CSP (`script-src`/`style-src`/`font-src 'self'`, `connect-src 'self'`) enforces it. The template editor's optional CDN features (Ace from cdnjs, js-beautify, Google Fonts) are now configured off or to the bundled copy instead of relying on the CSP to block them. Since 2.0 images are restricted too (see below).

## Findings addressed in 1.9.0

A full review of the PHP code (all pages, includes and the API) for vulnerabilities and logic errors. No critical finding; the following issues were fixed:

| # | Severity | Finding | Resolution |
|---|----------|---------|------------|
| 1 | Medium | Self-registration was **on by default**: anyone who could reach the login page could create an account (role *user*). | Off by default (`registrationAllowed()`); the sign-up link is only shown while it is on; the System status panel warns when it is on. |
| 2 | Medium | **Log flooding:** an anonymous client could create one audit row per request (invalid CSRF token on the login form, blocked login) and one API log row per pre-auth refusal (unknown endpoint, plain HTTP, wrong method) - filling the disk or pushing real entries out of the API log (bounded by `API_LOG_MAX_ROWS`). | `CSRF_FAILED`, `RATE_LIMIT_EXCEEDED` and `ACCOUNT_LOCKED` are stored at most once per minute per IP; API refusals without a checked token likewise (per IP and reason), as 429 answers already were. |
| 3 | Medium | All Signatures *Delete All* deleted whatever the request's scope said; with the new default scope (all users) a stale page or a crafted request could delete more than the user had confirmed. | The form sends the confirmed count; the server recounts the same scope and deletes nothing on a mismatch. Explicit "ALL users" confirmation without user selection or filter. |
| 4 | Low | Usernames and email addresses were unique only case-sensitively ("Admin" next to "admin": look-alike accounts). | Registration and profile changes compare case-insensitively. |
| 5 | Low | *Design -> Images* displayed `?message=` / `?error=` from the URL as page messages (text injection for phishing-style messages; arrays caused an error page). | Removed; messages only come from the session (flash). |
| 6 | Low | Array parameters (`?user_id[]=`, `?edit[]=`) caused type errors (HTTP 500 and log noise). | Type checks before use. |
| 7 | Low | Template Editor saved templates that were not valid UTF-8 (the import already refused them). | Refused with a message. |
| 8 | Info | Renaming/setting the default template was not audited; renaming/deleting the LDAP default template left a dangling setting. | Audit events `TEMPLATE_RENAMED`, `TEMPLATE_DEFAULT_SET`; the LDAP template setting follows the rename and is reset on delete. |
| 9 | Info | The *Compact* template loaded its icons from example.com (a third-party request from every preview and every received mail). | Uses the bundled icons; all URLs of the shipped templates are local. |

New controls:

* **LDAP -> Delete LDAP configuration** (staff, POST + CSRF + confirmation): deletes all `ldap_*` settings in one transaction, including the encrypted service-account password, and all LDAP preview files (they contain directory data). Audit event `LDAP_CONFIG_DELETED`.
* **System status** shows `FORCE_HTTPS`, `API_ALLOW_HTTP` and self-registration, so insecure switches are visible to the administrator.
* **Contrast:** colours of texts and buttons meet WCAG AA in both themes; the Template Editor's dialogs are readable in dark mode.

## 2.0.0: review and controls

The new code (optional fields and template sections, active / inactive signatures, Gmail
connector, *Copy signature*, CSP change) and every place that renders, imports or exports
signature fields were reviewed; the 2.0 test suite covers each control below against a running
instance, the Gmail connector against a local mock of the two Google endpoints (real HTTPS,
JWT signature and claims verified).

| # | Severity | Finding | Resolution |
|---|----------|---------|------------|
| 1 | Medium | **Pictures from any site:** the CSP allowed `img-src https: http:`, so a template (or a value pasted into it) could make every browser that opens a preview contact an outside server (IP address, time, tracking). | `img-src 'self' data: blob:` plus only the hosts listed under *Image hosts for embedding* - the same allow-list the server uses for embedding. Also for the sandboxed template preview. |
| 2 | Low | The demo template contained a hard-coded (fake) mobile number and web address, which ended up in real signatures. | Replaced by `{{#MOBILE}}...{{/MOBILE}}` and `{{#WEBSITE}}...{{/WEBSITE}}`. |

**Optional fields and template sections**

* `mobile` (same rules as `phone`) and `custom` (plain text, max. 150 characters, control characters removed) are validated on every path that writes them: generator, edit dialog, CSV import (preview and import), LDAP import (invalid mobile numbers are dropped). Values are HTML-escaped when rendered.
* Sections (`{{#KEY}}...{{/KEY}}`, `{{^KEY}}...{{/KEY}}`) and the element rules (`data-if-filled` / `data-if-empty`, beta.2) are evaluated on the **template only**, before the values are inserted; field values can never open or close a section or create a rule. Evaluating a rule only removes text, tags or the attribute itself - an element without a matching end tag loses only its start tag - and the result is sanitised again as before. Both are plain string operations (no DOM, no eval), identical on the server (`applyTemplateSections()`) and in the browser (`SafeHtml.fill()`); this is tested with the same inputs on both sides.
* Optional job title / phone (beta.2): the setting only changes whether an empty value is accepted; format checks for entered values stay as they are.
* The label of the custom field is administrator text, escaped on output.

**Active / inactive signatures**

* `set_active` / `bulk_active`: POST + CSRF; users can only change their own signatures, administrators and technicians any signature in their scope - the condition is part of the `UPDATE` itself. Audit events `SIGNATURE_ACTIVATED` / `SIGNATURE_DEACTIVATED` (bulk: `SIGNATURES_...`).
* The API leaves inactive signatures out by default (list, single signature, `email` filter), so no client - including pre-2.0 clients - can install them by mistake. `include_inactive` only accepts `0`/`1` (`true`/`false`). The Gmail connector selects active signatures of active users only.

**Gmail connector**

* Administrators only (`requireAdmin`), every action POST + CSRF; off by default. While it is off (or without key or domain) no request is sent - also a crafted POST is refused (tested).
* **Only two endpoints** are reachable: the transport refuses any URL other than `https://oauth2.googleapis.com/token` and `https://gmail.googleapis.com/gmail/v1/users/me/settings/sendAs/...`; HTTPS only (also for redirects, which are not followed), certificate and host name verified, timeouts, answers larger than 1 MB are aborted. The `token_uri` and the other URLs inside an uploaded key file are ignored.
* **Key handling:** the uploaded JSON (max. 16 KB) is checked (`type`, `client_email` of a Google service account, RSA key of at least 2048 bits that OpenSSL can read); only `client_email`, `private_key`, `private_key_id` are stored, encrypted with the application key (`encryptSecret`). The private key is never shown, logged or sent back to the browser. Upload and deletion are audited (`GMAIL_KEY_UPLOADED`, `GMAIL_KEY_DELETED`).
* **Least privilege:** the JWT asks for exactly one scope, `gmail.settings.basic`, for one mailbox at a time (`sub`), valid for at most one hour; tokens are kept in memory for the run only.
* **Scope of changes:** only addresses of the allowed domains, only active signatures of active users, only when the prepared HTML changed (or *force*). Before the first change the existing Gmail signature is saved; *Restore original* writes it back. Addresses are validated and URL-encoded before they become part of a URL.
* **Robustness:** a file lock prevents parallel runs (browser and cron); runs from the browser are limited (50 mailboxes, 4 minutes); after three connection errors in a row the run stops. Error texts from Google are shortened and escaped.
* *Preview* is computed locally and never contacts Google; *Test connection* only reads one signature.
* Audit events `GMAIL_SETTINGS_CHANGED`, `GMAIL_TEST`, `GMAIL_SYNC_RUN`, `GMAIL_SIGNATURE_RESTORED`, `GMAIL_MAILBOX_FORGOTTEN`.

**Copy signature**

* Runs only in the browser: the already rendered HTML is sanitised again, relative addresses are made absolute against the page itself, and the result goes to the local clipboard - nothing is sent anywhere.

## 2.0.0: navigation and unsaved-changes warning (design only)

* One shared sidebar (`includes/sidebar.php`) replaces 19 copies. Hiding a menu entry or tab is presentation only; every page still calls `requireLogin()` / `requireStaff()` / `requireAdmin()` itself - tested: technicians and users who open the admin pages directly are still redirected.
* All menu texts are escaped (`e()`); the sidebar code runs inside a function, so it cannot overwrite variables of the page.
* `js/nav.js` and `js/settings-search.js` are same-origin files, use DOM methods only (no HTML strings, no `eval`, no inline handlers) and send nothing anywhere.
* localStorage holds only two layout values (`subsig-sidebar`, `subsig-nav-closed`). Both are checked against fixed patterns (`collapsed` / `[a-z]{1,20}` group ids) before they are used as attributes on `<html>`; anything else is ignored - tested with injected markup.
* The settings search filters links that are already on the page; the typed text is never inserted as HTML and never sent to the server.
* Without JavaScript every link, the user menu and sign out stay reachable.
* Unsaved-changes warning (`js/unsaved.js`): compares form fields in memory only and uses the browser's own *Leave page?* dialog; no text of the page is put into the dialog, nothing is stored or sent. Saving the watched form never asks; Ctrl+S in the Template Editor submits the normal form (same CSRF token and server checks as the button).

## 2.0.1: rebuild of All Signatures and Generator

Code structure only - same functions, same checks; every change is covered by the browser
suites `test_page_all_signatures.py`, `test_page_generator.py` and `test_security.py`.

* **No inline script:** both pages set `CSP_STRICT_SCRIPTS`, so their policy is
  `script-src 'self'` without `'unsafe-inline'`. Behaviour comes from same-origin files only;
  buttons use data attributes (`data-post`, `data-action`, `data-autosubmit` ...) instead of
  `onclick`/`onchange`. The security suite fails if one of these pages contains inline script
  code or an `on...=` attribute.
* **Data for the scripts** (settings, texts, templates, row data, saved signature HTML) are
  JSON data blocks written by `jsonDataBlock()`: `<`, `>`, `&` and quotes are escaped, so a
  value such as `</script><script>...` stays data (unit test and browser test). The browser
  inserts values with `textContent`; signature HTML is sanitised again and shown only in
  `sandbox=""` frames. No translated text is inserted as HTML any more.
* **Actions first:** every POST (CSRF checked) is handled and answered with a redirect before
  any list or filter query runs. Single-signature actions keep the scope condition in the
  `UPDATE`/`DELETE` itself; bulk actions prepare one statement, run it in a transaction and add
  `AND user_id = :own` for users; tag actions stay staff only. *Delete all* still requires the
  confirmed count to match the list.
* **Generator form copy in the browser tab:** stored under a key per account
  (`subsig-form:generator:<id>`) and removed on sign-out (`js/nav.js`), so a second person in
  the same tab never sees it; the shared key of older versions is removed.
* **`generate.php`** only forwards POST requests to `generator.php` (same CSRF check, delete
  limited to the own signatures in the SQL); the unused session copy of the rendered signature
  is gone.

## 2.0.2: rebuild of Import & Export

Same approach as 2.0.1 for `csv_import.php`, `process_import.php`, `admin_ldap.php` and
`export_signatures.php`; covered by `test_page_csv_import.py`, `test_page_ldap_import.py`,
`test_page_export.py`, `test_security.py` and the unit tests `CsvImportTest.php` /
`LdapImporterTest.php`.

* **No inline script** on all four pages (`CSP_STRICT_SCRIPTS`). Settings and texts are JSON
  data blocks; confirmations of normal form buttons use `data-confirm` (handled in
  `js/post-action.js`).
* **CSV import:** writes happen only in POST requests with a CSRF token. The preview is kept in
  the session together with the target user, template and tag that were checked; *import*
  takes these values from the session, checks the right to import for that user again and that
  the user is still active, and writes all rows or none (transaction). Every row is validated
  again before it is written. The result page only displays the stored summary. Upload: 2 MB,
  `.csv` with a text MIME type, at most 2000 rows, values kept as text and escaped on output.
* **LDAP import:** staff only (unchanged). Previews are files in `private_data/tmp` written with
  mode `0600` under a random 32-hex token; loading checks the token format, the owner and the
  age (30 minutes), and only the owner's own expired preview is deleted. Deleting the
  configuration deletes all previews (they contain directory data). The stored bind password
  is never sent to the browser and is dropped when the server changes (unchanged).
* **Export:** GET only. Users always get their own signatures (`user_id` / `view_user` are
  ignored for them, also by `download_all.php`); staff may choose any existing user. CSV cells
  are protected against spreadsheet formulas (`csvSafeCell`).

## 2.0.3: rebuild of the Design section

`admin_templates.php`, `template_editor.php`, `backup_templates.php`, `admin_images.php`;
covered by `test_page_templates.py`, `test_page_template_editor.py`, `test_page_images.py`,
`test_unsaved.py`, `test_security.py` and `TemplateAdminTest.php`.

* **Finding fixed - file names in script code:** the image library wrote file names into
  `onclick="openLightbox('...')"`. `e()` escapes the quote as `&#039;`, but the browser decodes it
  before the handler runs, so a file name such as `x');alert(1);('.png` (placed in `img/` by FTP
  or similar - uploads always get safe names) ran script code. File names are now only data
  attributes read by `js/images.js` and inserted as `src` / `textContent`; the strict policy would
  block such a handler anyway.
* **No inline script** on the four pages (`CSP_STRICT_SCRIPTS`). The editor keeps
  `'unsafe-eval'` for Ace, but inline event handlers in markup pasted into Jodit are blocked by
  the browser (they are also removed by Jodit and by the server-side sanitiser on save).
* **One set of checks for templates** (`includes/template_admin.php`): size (512 KB), no
  `<?` processing instructions, UTF-8, then `sanitizeTemplateHtml()` - for the editor and the
  HTML import alike. File names come from `templateFileNameFor()` and must pass
  `isValidTemplateName()`; existing files are never overwritten by an import.
* **Images:** only JPG / PNG / GIF / WEBP, checked by the real content type (`finfo`) and
  `getimagesize()`; names made safe and unique; deleting accepts only raster files directly in
  `img/` (`isLibraryImageName`) - never vector files, `.htaccess` or paths. Upload limits respect
  PHP's own limits and are reported with the real size.
* Every action is POST + CSRF with a redirect; the backup ZIP is built in the private tmp
  directory and removed after the download.

## 2.0.4: rebuild of the Distribution section

`admin_api.php`, `admin_gmail.php`; covered by `test_page_api_tokens.py`, `test_page_gmail.py`,
`test_security.py`, `ApiTokensTest.php` and `GmailServiceTest.php`.

* **No inline script** on both pages (`CSP_STRICT_SCRIPTS`); the Gmail page had an inline
  `onsubmit` confirmation, now a `data-confirm` handled by `js/post-action.js`.
* **"Off" is enforced by the service, not by the page.** `GmailService` refuses test,
  synchronisation and restore while the connector is off (`assertReady`); the disabled buttons are
  only a convenience. `GmailServiceTest.php` drives the service with a stand-in transport and
  proves that nothing is sent while it is off, for a preview and for a dry run; that only addresses
  of the allowed domains are touched; that only the two fixed Google endpoints are used; that a
  `token_uri` in an uploaded key file is dropped; and that the original Gmail signature is saved
  before the first change. The browser suite never lets a request reach Google (a request that
  would is answered by the test itself).
* **Key file:** read through the shared upload helpers (`includes/uploads.php`), limited to
  16 KB, checked by `GmailService::parseServiceAccount` (service account, RSA >= 2048 bits) and
  stored encrypted; the page and `keyInfo()` never return the private key.
* **API tokens** (`includes/api_tokens.php`): 256 random bits, only the SHA-256 hash and a
  10-character prefix are stored; the clear text lives in the session for exactly one page view and
  every page is sent with `Cache-Control: no-store`. The list never reads the hash. Unknown or
  nested permission values are ignored; the expiry must be one of the offered choices. The state
  shown (active / expired / revoked) uses the same rule as the API, down to the second.
* **Finding fixed (minor):** *Forget* reported success for an address that SubSignature did not
  manage; it now says so.
* Every action is POST + CSRF with a redirect; the API address shown uses the `Host` header only
  when it looks like a host name.
* The browser tests start Chrome with its own background services (updates, sync) switched
  off; every suite still fails on any request of a page to another server.

## 2.0.5: rebuild of the System section

`admin_users.php`, `register.php`, `admin_config.php`, `admin_logs.php`; covered by
`test_page_users.py`, `test_page_register.py`, `test_page_config.py`, `test_page_logs.py`,
`test_security.py` and `SystemAdminTest.php`.

* **Finding fixed - own password without the current one:** the user list accepted
  `reset_password` for the administrator's own account (the button was only hidden). A stolen
  administrator session could set a new password without knowing the old one. All actions of the
  list now refuse the own account (`systemUserAction`); the own password is changed on the
  password page, which asks for the current one.
* **Administrators only, checked on the server:** every page calls `requireAdmin()`;
  `register.php` re-reads the role before it offers the role and status fields. A public sign-up
  is always a normal user with the default status, whatever is posted; roles come from a fixed
  list (`isValidRole`, now in `helpers.php`). The last active administrator is protected inside
  the SQL statement.
* **No inline script** on the four pages (`CSP_STRICT_SCRIPTS`). User names and logged values are
  only data (`textContent`, attributes); the log tabs never put a stored value into a selector.
* **SMTP password:** stored encrypted, never sent back to the browser, kept when the field stays
  empty, can be removed. The mailer hides the login in the debug log; the page masks it again.
  The system status warns about an SMTP login without encryption.
* **Registration:** POST + CSRF, attempts limited (answered with 429 and a normal page), the
  result answered with a redirect. Duplicate names and addresses are refused in any capitals.
* Every action is POST + CSRF with a redirect; the logs page is read only.

## 2.0.6: rebuild of the Account section

`profile.php`, `change_password.php`, `about.php`; covered by `test_page_account.py`,
`test_security.py` and `AccountTest.php`. With this round every page of the menu runs under
`CSP_STRICT_SCRIPTS`.

* **Profile:** only name and address are read from the form (`accountUpdateProfile`); user name,
  role and status never. Another account only for administrators; any other attempt is logged
  (`UNAUTHORIZED_ACCESS`) and shows the own profile. Addresses stay unique in any capitals.
* **Password change:** needs the current password, five wrong tries per account in 15 minutes (not
  per session or address), a delay after a wrong one; other sessions end through the password
  fingerprint, this one gets a new session id.
* **Finding fixed - bcrypt length:** `validatePasswordPolicy` accepted up to 200 characters, but
  bcrypt only uses the first 72 bytes. New passwords are limited to 72 bytes
  (`PASSWORD_MAX_BYTES`); existing hashes are unaffected.
* **About:** server details (PHP version, SAPI) for administrators only; the outside link has
  `rel="noopener noreferrer"`.
* POST + CSRF with a redirect on both forms.

## 2.0.7: login page and installer

`index.php`, `install.php`; covered by `test_page_login.py` and `test_security.py`. With this round
every page runs under `CSP_STRICT_SCRIPTS` (all PHP pages that output HTML).

* **Login** (unchanged rules, now covered by tests): one `password_verify()` for known and unknown
  names (same time), the same message for wrong and unknown names and for a deactivated account
  with a wrong password; "deactivated" only after the right password; limits per address (10 in
  5 minutes) and per name (5 in 15 minutes, unknown names too); `session_regenerate_id()` on
  sign-in. New: a failed POST is answered with a redirect, the user name is kept for one view
  (never the password).
* **Installer:** CSRF, checks inside `BEGIN IMMEDIATE`, locked with 403 once an administrator
  exists (also a second POST). The locked answer is a page without inline code.
* Recommendation (unchanged): run the installer right after deployment, or block `install.php`
  in the web server until you have done so.

## 2.1.0: scheduled LDAP import

`includes/ldap_schedule.php`, `tools/ldap_sync.php`, the card on `admin_config.php`; covered by
`LdapScheduleTest.php` and `test_page_ldap_schedule.py`.

* **Who:** the schedule is configured and started by hand by **administrators only** (technicians
  keep the interactive LDAP import). Checked: requireAdmin() on the page, both actions POST + CSRF,
  the web run uses the LDAP rate limit. Switching on needs a stored connection; the connection itself
  (and the rule that the bind password must be typed again when the server changes) is unchanged.
* **What a run may change:** only signatures with `source = 'ldap'`; manual and CSV signatures and
  user accounts never. Directory data is validated exactly like the interactive import; entries
  without a valid address are ignored. The target is `auto` or an active user (checked on save and
  on every run).
* **Deactivation instead of deletion:** vanished entries are only switched off (`ldap_auto_off = 1`,
  schema 11) and only these are switched on again. A decision by hand in All Signatures clears the
  flag, so the import never overrides an administrator. An empty result or a result cut off at
  5000 entries never deactivates anything.
* **Safety brake:** a run that would update or deactivate more than the chosen share of the
  existing directory signatures writes nothing (`LDAP_SCHEDULE_BLOCKED`); the override is an
  explicit, confirmed action (`--ignore-brake` / *Run anyway*) and is logged.
* **One transaction, one run:** the whole run (import + (de)activation) is one `BEGIN IMMEDIATE`
  transaction; a file lock stops parallel runs. Web runs use the same rate limit as the LDAP page.
* **Finding fixed before release - technicians could steer an administrator feature:** technicians
  may edit the LDAP settings (server, filter, mapping). With a schedule on, such a change would have
  been followed by every later run without anyone noticing - including deactivating signatures if
  the brake was set to "off", or importing data from a server of the technician's choice into all
  signatures, repeatedly. Fix: an administrator approval (fingerprint of the settings that decide
  which server is asked and what is imported, not the password). A change by anyone but an
  administrator pauses the schedule (logged as `LDAP_SCHEDULE_PAUSED`, shown on the Settings page
  and in the system status) until an administrator saves it again.
* **Finding fixed - brake override:** *Run anyway* was only hidden in the page; the server accepted
  `mode=force` at any time. Now accepted only after a run that the brake stopped.
* **Finding fixed - CLI as root:** running the tools as root (a common mistake in crontabs) would
  have created the database journal, lock and log files as root, locking the web server out, and
  ran application code as root. Both tools now refuse root and any user that does not own the
  database (`tools/cli_guard.php`, checked before the application is loaded). Setup errors end
  CLI runs with exit code 2 (they ended with 0).
* **CLI:** `tools/ldap_sync.php` refuses to run outside the CLI, reads the same database as the web
  server user, prints only counts (never directory data) and has distinct exit codes for cron.
* **Status page:** the stored error detail of a run is shown as text (escaped, cut to 300
  characters); POST + CSRF + redirect for save and run.

## 2.1.1: email address rules, review of the scheduled LDAP import

`includes/signature_addresses.php`; covered by `SignatureAddressesTest.php` and
`test_page_addresses.py`.

* **Finding (since 2.0), fixed - signature on another person's mailbox:** a user could save a
  signature with any address. The Gmail connector and the Domino agent install the newest active
  signature per address, so a user could place content and links in a manager's signature. Fix:
  own-address rule (setting, on by default) checked on the server in every path a user can write
  an address or make a signature active: generator save, edit (`update_one`), `set_active`,
  `bulk_active` (foreign ones are skipped and reported), own CSV import (preview and again in the
  import transaction). Staff are trusted with any address.
* **Bypass closed - account address:** with the rule on, a user cannot change the own account
  address (server-side in `accountUpdateProfile()`, the field is read-only). Otherwise a user could
  claim an unused address (e.g. of a manager without an account) and then use it - also as target
  of the LDAP import *Automatically by email address*.
* **Duplicate rule cannot be abused across accounts by users:** it only runs after the address
  check, so a user can only deactivate signatures that use the user's own address.
* **Legacy data:** not changed automatically. Filters and status rows (administrators) list
  active signatures of users with a foreign address and duplicate addresses. The *Duplicate
  addresses* filter shows users only duplicates among their own signatures (no information about
  other accounts); *Another person's address* is staff-only.
* **Integrity:** insert/update/activation and the rule run in one transaction; deactivated
  signatures are never deleted and get `ldap_auto_off = 0` (the LDAP schedule never switches them
  on again). Comparison is ASCII case-insensitive, identical in PHP (`addressKey`) and SQL
  (`COLLATE NOCASE`, index since schema 12).
* **Scheduled import review:** brake now counts creations and duplicate deactivations (a wrong
  filter with a fixed target could create thousands of signatures unbraked); ID-only updates of
  legacy rows no longer trip the brake; a returning entry is not reactivated when its address is
  taken; `NULL` in `is_active` is treated as active; server error texts are stripped of C0/C1
  control and bidi characters before they are stored, logged or printed (terminal escape
  injection via a hostile directory server, e.g. a preview against unapproved settings).

## Residual risks and recommendations

* **The Gmail service-account key is powerful.** With domain-wide delegation it can change the signature of every mailbox in the domain (and nothing else, with the single scope). Create a dedicated service account for SubSignature, delegate only `gmail.settings.basic`, keep `secret.key` and the database protected, and delete or rotate the key in Google if the server is compromised. Signatures written to Gmail contain links to the public address of SubSignature for pictures; only publish the image directory, not the application, if possible.

* **Run behind HTTPS.** Without it, session cookies lose the `Secure` flag and the API refuses to work by design.
* **Administrators and technicians are trusted with templates.** Both can edit template HTML and configure the LDAP filter. Sanitizing is defence in depth, not a substitute for trust. Restrict access to the tooling by network if possible and give the technician role sparingly.
* **`secret.key` protects stored secrets.** Anyone who can read both the database and `secret.key` can decrypt the SMTP/LDAP passwords. Keep `private_data/` outside the web root with mode 0750 and back both up together.
* **Directory users do not get accounts.** Users who should log in to SubSignature must be created by an administrator (or register, if self-registration is switched on); the LDAP import only fills their signatures. There is deliberately no LDAP login: the login page never accepts directory passwords.
* **Bundled JavaScript libraries** (Jodit, Ace, Font Awesome) are third-party code and need to be updated by the project maintainers; they were not audited here.
* **`install.php` is reachable until the first administrator exists.** Create the admin right after deployment, or remove the file.
* **No two-factor authentication** is implemented. Consider SSO/VPN in front of the application for sensitive environments.
* **SQLite** is file based: protect the data directory with correct file system permissions.
