# Gmail (Google Workspace) connector - beta

SubSignature 2.0 can write its signatures into the Gmail settings of your Google Workspace
users ("send as" signature of each mailbox). The connector is **off by default**; while it is
off, SubSignature never contacts Google. Only Google Workspace accounts are supported, not
private gmail.com addresses.

## How it works

* A Google Cloud **service account** with **domain-wide delegation** acts on behalf of each
  user, for exactly one scope: `https://www.googleapis.com/auth/gmail.settings.basic`
  (read and change Gmail settings such as the signature - no access to mails).
* Per address SubSignature takes the **newest active signature of an active user** (newest =
  latest change, then the higher ID - the same rule as the HCL Domino agent), only for the
  **allowed domains**, and writes it with the Gmail API (`users.settings.sendAs.patch`).
* A mailbox is only written when its signature changed since the last run. Before the first
  change the signature found in Gmail is saved; **Restore original** puts it back.
* Inactive or deleted signatures are **left as they are** in Gmail.
* Each mailbox appears as device **Gmail** in the sync-status badge of *All Signatures*.

Only two addresses are ever contacted, over HTTPS with certificate verification:
`https://oauth2.googleapis.com/token` and `https://gmail.googleapis.com/gmail/v1/...`.

## Setup

### 1. Google Cloud console

1. Create a project (or use an existing one) and **enable the Gmail API**.
2. *IAM & Admin -> Service accounts*: create a service account (e.g. `subsignature-sync`).
   It needs no roles in the project.
3. Open the service account -> *Keys* -> *Add key* -> *JSON*. The downloaded file is a
   password: keep it safe, do not mail it around.
4. Note the **client ID** (a long number) of the service account.

### 2. Google Admin console (super administrator)

*Security -> Access and data control -> API controls -> Domain-wide delegation -> Add new*:

* Client ID: the client ID of the service account
* OAuth scopes: `https://www.googleapis.com/auth/gmail.settings.basic` (only this one)

It can take a while until the delegation is active (usually minutes).

### 3. SubSignature (Distribution -> Gmail)

1. **Upload the key file.** It is checked, stored encrypted and never shown again. Only the
   client e-mail address, the client ID and the private key are used.
2. **Allowed Google Workspace domains:** one per line, e.g. `example.com`.
3. **Public address of SubSignature (for pictures):** Gmail loads signature pictures from the
   internet. Pictures from *Design -> Images* are linked with this https address, e.g.
   `https://signatures.example.com/`. It must be reachable from the internet (at least the
   `img/` directory). Without it, such pictures are left out.
4. Switch the connector on and save.
5. **Preview** - shows for every address what the next run would do. Google is not contacted.
6. **Test connection** with your own address - reads the current Gmail signature, changes
   nothing. Typical errors:
   * *domain-wide delegation ... is missing* - step 2 not done (or not active yet), or another
     scope / client ID was entered;
   * *not a user of your Google Workspace* - the address is an alias, a group, suspended, or
     not in your Workspace.
7. **Synchronise now** - optionally for one address first. A run from the browser handles at
   most 50 mailboxes; start it again for more, or use the command line.

### 4. Regular runs (cron)

```sh
# report only - Google is not contacted
sudo -u www-data php /var/www/subsignature/tools/gmail_sync.php
# write changed signatures
sudo -u www-data php /var/www/subsignature/tools/gmail_sync.php --apply
# options: --address=user@example.com  --limit=200  --force (rewrite unchanged ones)
```

Run it as the web server user (it reads the same database and key). Since 2.1 the script refuses
to run as root or as a user that does not own the database (files created as root would lock the
web server out). Exit code `0` = no errors, `1` = some mailboxes failed, `2` = not possible
(switched off, another run active, wrong system user, setup error, ...).
Example crontab entry (hourly):

```
17 * * * * www-data php /var/www/subsignature/tools/gmail_sync.php --apply > /dev/null
```

Set *System -> Settings -> Agent sync freshness window* longer than the interval, so the
badges stay green between runs.

## Templates for Gmail

* Gmail cleans up the HTML of a signature (no scripts, limited CSS) and allows at most
  10,000 characters. Comments and `<meta>` tags are removed by SubSignature before sending.
* **Pictures stored inside the template (`data:` URIs) are left out** - Gmail does not keep
  them. Upload pictures in *Design -> Images* and use those.
* Pictures on other https servers are kept as they are.

## Security notes

* The key can change the signature of every mailbox of the domain - create a dedicated service
  account, delegate only the one scope, protect `private_data/` (database and `secret.key`) and
  delete the key in Google if the server is ever compromised. *Delete key* in SubSignature
  switches the connector off.
* The connector is available to administrators only; every action is written to the audit log
  (`GMAIL_*` events).
