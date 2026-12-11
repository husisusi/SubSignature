# Tests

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
| `unit/SanitizerTest.php` | No scripts, event handlers, script URLs or dangerous CSS survive the template sanitiser; normal signature HTML stays untouched. |
| `unit/TemplateRulesTest.php` | "Hide when empty": text sections and `data-if-filled` / `data-if-empty`, escaping of values, values can never open or close a rule, no slowdown on hostile input. |
| `unit/ShippedTemplatesTest.php` | The shipped templates render without leftovers, hide empty lines, and their output stays byte-identical (golden hashes). |
| `unit/ValidationTest.php` | Signature fields, phone numbers, usernames, password policy, CSV formula injection, template names, path checks. |
| `unit/CryptoTest.php` | Encryption of stored secrets: round trip, random nonce, tampering detected, key file mode `0600`. |
| `unit/TranslationsTest.php` | All language files valid, `{placeholders}` kept, no markup in translations. |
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

## On GitHub

`.github/workflows/tests.yml` runs on every push and pull request: PHP syntax check, these
tests on PHP 8.0, 8.2, 8.4 and 8.5, the translation check, a JavaScript syntax check, and
`go vet` / `go test` for the desktop agent. The workflow can only read the repository and gets
no secrets.
