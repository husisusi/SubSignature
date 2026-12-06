# Signature templates

A template is an HTML file in `public_html/templates/` (`signature_*.html`), edited in
**Admin -> Add/Edit Templates**. When a signature is rendered, SubSignature fills in the
placeholders, applies the "hide when empty" rules and sanitises the result. The desktop agent,
the HCL Domino agent, the Gmail connector, the previews and *Copy signature* all get exactly the
same result from the server.

## Placeholders

| Placeholder | Content | Can be empty? |
|---|---|---|
| `{{NAME}}` | Full name | no |
| `{{EMAIL}}` | Email address | no |
| `{{ROLE}}` | Job title / position | if made optional (see below), or from an LDAP import |
| `{{PHONE}}` | Phone number as entered | if made optional, or from an LDAP import |
| `{{PHONE_CLEAN}}` | Phone number, digits and `+` only - for `tel:` links | like `{{PHONE}}` |
| `{{MOBILE}}` | Mobile number | yes (optional field) |
| `{{MOBILE_CLEAN}}` | Mobile number for `tel:` links | yes |
| `{{CUSTOM}}` | Free field; its label is set under *Admin -> Configuration* (e.g. department, pronouns) | yes |
| `{{COMPANY}}` `{{WEBSITE}}` `{{ADDRESS}}` `{{DISCLAIMER}}` | Company-wide values from *Admin -> Configuration -> Company details* | when not configured |

Values are always HTML-escaped. `{{ADDRESS}}` and `{{DISCLAIMER}}` keep their line breaks.

**Required fields:** name and email are always required. Under *Admin -> Configuration ->
Company details -> Required fields* you decide whether job title and phone number must be filled
in (generator, edit dialog, CSV import). Default: both required, as before 2.0. Signatures
imported from LDAP may have an empty job title or phone in any case.

## Hide when empty

If a signature has no value for a field, its line should disappear completely - including the
label ("Tel:"), an icon, a separator ("|") and the line break. That is what these rules do.

### In the Template Editor (recommended)

* **Hide when empty -> Selected text:** choose the field, select the label and the placeholder
  (e.g. `Tel: {{PHONE}}`) and click the button. A line break right after the selection is
  included automatically, links around the placeholder too.
* **Hide when empty -> Whole line / table row:** click into the line and click the button. The
  table row, paragraph, `<div>` or list item disappears when the field is empty. Refused if the
  line also contains other fields (they would disappear too).
* **Remove line rule:** removes the rule of the line at the cursor.
* **Template check:** lists every field that can be empty and has no rule yet. *Add rule* picks
  the right form by itself: the whole table row when the field is alone in it (the label may sit
  in another cell), the whole paragraph, the line up to the line break, or - when other fields
  share the line - just the text right before the placeholder (e.g. ` | {{ROLE}}`).
* **Preview -> Optional fields empty:** shows the template with empty job title, phone, mobile and
  free field.

### By hand: text sections

```html
{{#PHONE}}Tel: {{PHONE}}<br>{{/PHONE}}
```

`{{#KEY}}...{{/KEY}}` keeps its content only when the field has a value.
`{{^KEY}}...{{/KEY}}` is the opposite: only when the field is **empty** - useful for a fallback:

```html
{{#PHONE}}Tel: {{PHONE}}{{/PHONE}}{{^PHONE}}Main office: +49 89 1234-0{{/PHONE}}
```

Sections of different fields can be nested. A separator only when both fields are set:

```html
{{#PHONE}}Tel {{PHONE}}{{/PHONE}}{{#PHONE}}{{#MOBILE}} | {{/MOBILE}}{{/PHONE}}{{#MOBILE}}Mobile {{MOBILE}}{{/MOBILE}}
```

### By hand: whole elements

```html
<tr data-if-filled="PHONE"><td>Tel</td><td>{{PHONE}}</td></tr>
<p data-if-filled="PHONE MOBILE">...</p>      <!-- shown if at least one of them is set -->
<div data-if-empty="MOBILE">...</div>         <!-- shown only if MOBILE is empty -->
<img data-if-filled="PHONE" src="img/phone.png" alt="">
```

`data-if-filled` keeps the element (with everything inside) only when the field - or, with
several names, at least one of them - has a value; `data-if-empty` only when all are empty. The
attribute itself never appears in the signature. Works on every element: `tr`, `p`, `div`, `li`,
`span`, `img`, `table`, ...

### Things to know

* **Table rows: use the attribute, not text markers.** Text between `</tr>` and `<tr>` is moved
  out of the table by every browser - also by the WYSIWYG editor when you open the template. Put
  `data-if-filled` on the `<tr>` instead (the *Whole line / table row* button does that).
* **Include the line break.** `{{#PHONE}}Tel: {{PHONE}}{{/PHONE}}<br>` leaves an empty line;
  `{{#PHONE}}Tel: {{PHONE}}<br>{{/PHONE}}` does not.
* **Do not cut through formatting.** A section should start and end in the same element:
  `<b>{{#PHONE}}Tel: {{PHONE}}{{/PHONE}}</b>` is fine, `<b>Tel: {{#PHONE}}{{PHONE}}</b>{{/PHONE}}`
  is not. The editor refuses such a selection.
* Field values can never open or close a section - the rules are evaluated on the template before
  the values are inserted. Unbalanced markers are removed, never shown.
* Changing rules only changes signatures whose fields are empty: with all fields set, the output
  (and its hash) stays byte for byte the same, so clients do not reinstall everything.

## Pictures

* Upload pictures in **Manage Images** and use them as `img/...`. They work everywhere: desktop
  agent, HCL Notes (embedded), Gmail (linked through the public address, see `docs/GMAIL.md`).
* Pictures on other servers only show in SubSignature's previews if their host is listed under
  *Admin -> Configuration -> Image hosts for embedding* (https only); the same list decides which
  ones are embedded for HCL Notes.
* Pictures stored inside the template as `data:` URIs are handed to the desktop agent and embedded
  for HCL Notes, but Gmail does not keep them - prefer pictures from *Manage Images*.

## Tips for mail clients

* Use tables for layout and inline `style="..."`; many mail programs ignore `<style>` blocks
  partly or completely.
* Give pictures a fixed `width` and `height`.
* Check the result with *Show all signatures* in **All Signatures** and on a real device.
