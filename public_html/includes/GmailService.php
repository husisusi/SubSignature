<?php
/**
 * includes/GmailService.php
 *
 * Google Workspace (Gmail) connector - optional, OFF by default.
 *
 * Writes the SubSignature signature of each managed address into the Gmail
 * "send as" settings of that mailbox (Gmail API users.settings.sendAs.patch).
 * It uses a Google Cloud service account with domain-wide delegation for
 * exactly one scope, https://www.googleapis.com/auth/gmail.settings.basic.
 *
 * Security rules (SubSignature never contacts any other site):
 *   - Nothing is sent anywhere unless an administrator switched the connector on.
 *   - Only two fixed HTTPS endpoints are ever contacted: the Google token
 *     endpoint and the Gmail API. The token_uri inside an uploaded key file is
 *     ignored, certificates are verified, redirects are not followed and the
 *     size of every answer is limited.
 *   - The service-account key is stored encrypted (encryptSecret) and never
 *     shown or sent back to the browser.
 *   - Only addresses of the allowed Workspace domains are touched, and only
 *     with the newest ACTIVE signature of an ACTIVE user.
 *   - The signature found in Gmail before SubSignature changed it for the first
 *     time is saved and can be put back (restore).
 *   - Pictures: Gmail needs public https addresses. Pictures stored in
 *     SubSignature are linked through the configured public address of this
 *     installation; data: pictures cannot be used by Gmail and are left out.
 */

if (!defined('SUBSIG_BOOTSTRAPPED')) {
    http_response_code(404);
    exit;
}

const GMAIL_TOKEN_URL   = 'https://oauth2.googleapis.com/token';
const GMAIL_API_PREFIX  = 'https://gmail.googleapis.com/gmail/v1/users/me/settings/sendAs/';
const GMAIL_SCOPE       = 'https://www.googleapis.com/auth/gmail.settings.basic';
const GMAIL_DEVICE_ID   = 'Gmail';
const GMAIL_KEY_MAX_BYTES     = 16384;      // a service-account key file is about 2.3 KB
const GMAIL_RESPONSE_MAX_BYTES = 1048576;   // answers from Google are small; 1 MB is plenty
const GMAIL_SIGNATURE_MAX     = 10000;      // Gmail's limit for a signature (characters)
const GMAIL_WEB_RUN_LIMIT     = 50;         // mailboxes per run started from the browser
const GMAIL_MAX_DOMAINS       = 20;

class GmailException extends RuntimeException
{
    /** config | connection | auth | api | local */
    public $kind;

    public function __construct(string $message, string $kind = 'api')
    {
        parent::__construct($message);
        $this->kind = $kind;
    }
}

/**
 * HTTP transport. The real one is GmailCurlTransport; the tests use a fake.
 */
interface GmailTransport
{
    /** @return array ['status' => int, 'body' => string] - throws GmailException(kind=connection) */
    public function request(string $method, string $url, array $headers, ?string $body): array;
}

class GmailCurlTransport implements GmailTransport
{
    public function request(string $method, string $url, array $headers, ?string $body): array
    {
        // Defence in depth: whatever the caller asks for, only the two fixed
        // Google endpoints can be reached through this transport.
        if ($url !== GMAIL_TOKEN_URL && strncmp($url, GMAIL_API_PREFIX, strlen(GMAIL_API_PREFIX)) !== 0) {
            throw new GmailException('Refused: not a Google endpoint.', 'config');
        }
        if (!in_array($method, ['GET', 'POST', 'PATCH'], true)) {
            throw new GmailException('Refused: unsupported HTTP method.', 'config');
        }
        if (!function_exists('curl_init')) {
            throw new GmailException('The PHP extension "curl" is missing on the SubSignature server.', 'config');
        }

        $buffer = '';
        $tooLarge = false;
        $ch = curl_init($url);
        $opts = [
            CURLOPT_CUSTOMREQUEST  => $method,
            CURLOPT_HTTPHEADER     => $headers,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS      => 0,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_CONNECTTIMEOUT => 10,
            CURLOPT_TIMEOUT        => 30,
            CURLOPT_HEADER         => false,
            CURLOPT_USERAGENT      => 'SubSignature/' . APP_VERSION . ' (Gmail connector)',
            CURLOPT_WRITEFUNCTION  => function ($handle, string $chunk) use (&$buffer, &$tooLarge): int {
                if (strlen($buffer) + strlen($chunk) > GMAIL_RESPONSE_MAX_BYTES) {
                    $tooLarge = true;
                    return 0;               // aborts the transfer
                }
                $buffer .= $chunk;
                return strlen($chunk);
            },
        ];
        if (defined('CURLOPT_PROTOCOLS_STR')) {
            $opts[CURLOPT_PROTOCOLS_STR] = 'https';
            $opts[CURLOPT_REDIR_PROTOCOLS_STR] = 'https';
        } else {
            $opts[CURLOPT_PROTOCOLS] = CURLPROTO_HTTPS;
            $opts[CURLOPT_REDIR_PROTOCOLS] = CURLPROTO_HTTPS;
        }
        if ($body !== null) {
            $opts[CURLOPT_POSTFIELDS] = $body;
        }
        curl_setopt_array($ch, $opts);
        $ok = curl_exec($ch);
        $status = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $errno = curl_errno($ch);
        $error = curl_error($ch);
        curl_close($ch);

        if ($tooLarge) {
            throw new GmailException('The answer from Google was too large.', 'connection');
        }
        if ($ok === false || $errno !== 0) {
            throw new GmailException('Google could not be reached (' . cleanText($error, 150) . ').', 'connection');
        }
        return ['status' => $status, 'body' => $buffer];
    }
}

class GmailService
{
    private $db;
    private $transport;
    /** @var array|null decrypted service account (client_email, private_key, ...) */
    private $account = null;
    private $tokens = [];

    public function __construct(SQLite3 $db, ?GmailTransport $transport = null)
    {
        $this->db = $db;
        $this->transport = $transport ?? new GmailCurlTransport();
    }

    // ------------------------------------------------------------------
    // Settings
    // ------------------------------------------------------------------

    public static function enabled(SQLite3 $db): bool
    {
        return getSetting($db, 'gmail_enabled', '0') === '1';
    }

    /** @return string[] allowed Workspace domains, lower case */
    public static function domains(SQLite3 $db): array
    {
        return self::parseDomains(getSetting($db, 'gmail_domains', ''));
    }

    /** @return string[] */
    public static function parseDomains(string $raw): array
    {
        $out = [];
        foreach (preg_split('/[\s,;]+/', strtolower($raw)) ?: [] as $d) {
            $d = trim($d);
            if ($d === '' || strlen($d) > 253) {
                continue;
            }
            if (preg_match('/^(?=.*[a-z])[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/', $d)) {
                $out[$d] = true;
            }
            if (count($out) >= GMAIL_MAX_DOMAINS) {
                break;
            }
        }
        return array_keys($out);
    }

    /** Public https address of this installation, used to link its pictures ('' = not set). */
    public static function imageBaseUrl(SQLite3 $db): string
    {
        return self::normaliseBaseUrl(getSetting($db, 'gmail_image_base_url', ''));
    }

    /** "https://host[:port]/path/" or '' when the value is not such an address. */
    public static function normaliseBaseUrl(string $url): string
    {
        $url = trim($url);
        if ($url === '') {
            return '';
        }
        if (!preg_match('#^https://([a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?)(:\d{1,5})?(/[A-Za-z0-9._~\-/%]*)?$#i', $url, $m)) {
            return '';
        }
        $path = $m[3] ?? '';
        if ($path === '' || substr($path, -1) !== '/') {
            $path .= '/';
        }
        if (strpos($path, '..') !== false) {
            return '';
        }
        return 'https://' . strtolower($m[1]) . ($m[2] ?? '') . $path;
    }

    /** True when a key is stored. */
    public static function hasKey(SQLite3 $db): bool
    {
        return getSetting($db, 'gmail_service_account', '') !== '';
    }

    /** Public part of the stored key for display (never the private key). */
    public static function keyInfo(SQLite3 $db): array
    {
        return [
            'client_email'   => getSetting($db, 'gmail_sa_email', ''),
            'client_id'      => getSetting($db, 'gmail_sa_client_id', ''),
            'private_key_id' => getSetting($db, 'gmail_sa_key_id', ''),
        ];
    }

    /**
     * Checks an uploaded service-account key file (JSON) and returns only the
     * parts that are needed. Everything else in the file (token_uri, auth URLs,
     * ...) is ignored, so a manipulated file cannot redirect anything.
     *
     * @return array [array|null $account, string $error]
     */
    public static function parseServiceAccount(string $json): array
    {
        if ($json === '' || strlen($json) > GMAIL_KEY_MAX_BYTES) {
            return [null, t('The key file is empty or too large.')];
        }
        $data = json_decode($json, true);
        if (!is_array($data)) {
            return [null, t('The key file is not valid JSON.')];
        }
        if (($data['type'] ?? '') !== 'service_account') {
            return [null, t('This is not a service-account key (type must be "service_account").')];
        }
        $email = strtolower((string)($data['client_email'] ?? ''));
        if (!preg_match('/^[a-z0-9][a-z0-9.\-]{0,62}@[a-z0-9][a-z0-9\-]{0,62}\.iam\.gserviceaccount\.com$/', $email)) {
            return [null, t('The key file has no valid client_email of a Google service account.')];
        }
        $pem = (string)($data['private_key'] ?? '');
        if (strlen($pem) > 8192 || strpos($pem, '-----BEGIN PRIVATE KEY-----') === false) {
            return [null, t('The key file contains no private key.')];
        }
        $key = openssl_pkey_get_private($pem);
        if ($key === false) {
            return [null, t('The private key in the key file cannot be read.')];
        }
        $details = openssl_pkey_get_details($key);
        if (!is_array($details) || ($details['type'] ?? -1) !== OPENSSL_KEYTYPE_RSA || ($details['bits'] ?? 0) < 2048) {
            return [null, t('The private key must be an RSA key with at least 2048 bits.')];
        }
        $keyId = (string)($data['private_key_id'] ?? '');
        $clientId = (string)($data['client_id'] ?? '');
        return [[
            'client_email'   => $email,
            'private_key'    => $pem,
            'private_key_id' => preg_match('/^[a-f0-9]{8,64}$/i', $keyId) ? strtolower($keyId) : '',
            'client_id'      => preg_match('/^\d{5,30}$/', $clientId) ? $clientId : '',
        ], ''];
    }

    /** Stores a checked key (encrypted). */
    public static function storeKey(SQLite3 $db, array $account): void
    {
        setSetting($db, 'gmail_service_account', encryptSecret((string)json_encode([
            'client_email'   => $account['client_email'],
            'private_key'    => $account['private_key'],
            'private_key_id' => $account['private_key_id'],
        ])));
        setSetting($db, 'gmail_sa_email', $account['client_email']);
        setSetting($db, 'gmail_sa_client_id', $account['client_id']);
        setSetting($db, 'gmail_sa_key_id', $account['private_key_id']);
    }

    /** Removes the key and switches the connector off. */
    public static function deleteKey(SQLite3 $db): void
    {
        foreach (['gmail_service_account', 'gmail_sa_email', 'gmail_sa_client_id', 'gmail_sa_key_id'] as $k) {
            setSetting($db, $k, '');
        }
        setSetting($db, 'gmail_enabled', '0');
    }

    private function account(): array
    {
        if ($this->account === null) {
            $raw = decryptSecret(getSetting($this->db, 'gmail_service_account', ''));
            $data = json_decode($raw, true);
            if (!is_array($data) || empty($data['client_email']) || empty($data['private_key'])) {
                throw new GmailException(t('No usable service-account key is stored (upload it again).'), 'config');
            }
            $this->account = $data;
        }
        return $this->account;
    }

    /** Throws unless the connector is switched on and complete. */
    private function assertReady(): void
    {
        if (!self::enabled($this->db)) {
            throw new GmailException(t('The Gmail connector is switched off.'), 'config');
        }
        if (!self::domains($this->db)) {
            throw new GmailException(t('No Google Workspace domain is allowed yet.'), 'config');
        }
        $this->account();
    }

    /** True when the address belongs to one of the allowed domains. */
    public function addressAllowed(string $email): bool
    {
        if (!filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($email) > 254) {
            return false;
        }
        $domain = strtolower(substr((string)strrchr($email, '@'), 1));
        return in_array($domain, self::domains($this->db), true);
    }

    // ------------------------------------------------------------------
    // Google: token and send-as settings
    // ------------------------------------------------------------------

    private static function b64url(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    /** Signed JWT (RS256) for the token request, acting as $subject. */
    public function buildAssertion(string $subject, int $now): string
    {
        $acc = $this->account();
        $header = ['alg' => 'RS256', 'typ' => 'JWT'];
        if (!empty($acc['private_key_id'])) {
            $header['kid'] = $acc['private_key_id'];
        }
        $claims = [
            'iss'   => $acc['client_email'],
            'scope' => GMAIL_SCOPE,
            'aud'   => GMAIL_TOKEN_URL,
            'sub'   => $subject,
            'iat'   => $now,
            'exp'   => $now + 3600,
        ];
        $input = self::b64url((string)json_encode($header, JSON_UNESCAPED_SLASHES)) . '.'
               . self::b64url((string)json_encode($claims, JSON_UNESCAPED_SLASHES));
        $key = openssl_pkey_get_private($acc['private_key']);
        if ($key === false || !openssl_sign($input, $signature, $key, OPENSSL_ALGO_SHA256)) {
            throw new GmailException(t('The private key in the key file cannot be read.'), 'config');
        }
        return $input . '.' . self::b64url($signature);
    }

    /** Access token for one mailbox (cached for the run). */
    private function accessToken(string $email): string
    {
        $email = strtolower($email);
        if (isset($this->tokens[$email]) && $this->tokens[$email]['until'] > time() + 60) {
            return $this->tokens[$email]['token'];
        }
        $body = http_build_query([
            'grant_type' => 'urn:ietf:params:oauth:grant-type:jwt-bearer',
            'assertion'  => $this->buildAssertion($email, time()),
        ], '', '&');
        $res = $this->transport->request('POST', GMAIL_TOKEN_URL, ['Content-Type: application/x-www-form-urlencoded', 'Accept: application/json'], $body);
        $data = json_decode($res['body'], true);
        if ($res['status'] !== 200) {
            $code = is_array($data) ? (string)($data['error'] ?? '') : '';
            $desc = is_array($data) ? cleanText((string)($data['error_description'] ?? ''), 160) : '';
            if ($code === 'unauthorized_client') {
                $msg = t('Google refused the service account: domain-wide delegation for the scope gmail.settings.basic is missing (Google Admin console).');
            } elseif ($code === 'invalid_grant') {
                $msg = t('Google refused the login for this address: not a user of your Google Workspace, suspended, or the key was revoked.');
            } else {
                $msg = t('Google refused the login (HTTP {status}).', ['status' => $res['status']]);
            }
            if ($desc !== '') {
                $msg .= ' (' . $desc . ')';
            }
            throw new GmailException($msg, 'auth');
        }
        $token = is_array($data) ? (string)($data['access_token'] ?? '') : '';
        if (!preg_match('/^[A-Za-z0-9._\-~+\/]{10,4096}=*$/', $token)) {
            throw new GmailException(t('Google sent no usable access token.'), 'auth');
        }
        $ttl = max(60, min(3600, (int)($data['expires_in'] ?? 3600)));
        $this->tokens[$email] = ['token' => $token, 'until' => time() + $ttl];
        return $token;
    }

    private function apiUrl(string $email): string
    {
        return GMAIL_API_PREFIX . rawurlencode(strtolower($email));
    }

    private function apiError(array $res): GmailException
    {
        $data = json_decode($res['body'], true);
        $msg = is_array($data) ? cleanText((string)($data['error']['message'] ?? ''), 160) : '';
        if ($res['status'] === 404) {
            return new GmailException(t('Gmail does not know this address as a "send as" address of the mailbox.'), 'api');
        }
        return new GmailException(t('The Gmail API answered with HTTP {status}.', ['status' => $res['status']]) . ($msg !== '' ? ' (' . $msg . ')' : ''), 'api');
    }

    /** The signature currently set in Gmail for the address. */
    public function fetchSignature(string $email): string
    {
        $res = $this->transport->request('GET', $this->apiUrl($email), [
            'Authorization: Bearer ' . $this->accessToken($email), 'Accept: application/json',
        ], null);
        if ($res['status'] !== 200) {
            throw $this->apiError($res);
        }
        $data = json_decode($res['body'], true);
        if (!is_array($data)) {
            throw new GmailException(t('The Gmail API sent an answer that is not JSON.'), 'api');
        }
        return (string)($data['signature'] ?? '');
    }

    private function writeSignature(string $email, string $html): void
    {
        $res = $this->transport->request('PATCH', $this->apiUrl($email), [
            'Authorization: Bearer ' . $this->accessToken($email),
            'Content-Type: application/json; charset=utf-8',
            'Accept: application/json',
        ], (string)json_encode(['signature' => $html], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
        if ($res['status'] !== 200) {
            throw $this->apiError($res);
        }
    }

    // ------------------------------------------------------------------
    // Preparing the HTML for Gmail
    // ------------------------------------------------------------------

    /**
     * Makes a rendered (sanitised) signature usable in Gmail: local picture and
     * link addresses become absolute https addresses below the configured
     * public address; data: pictures are removed (Gmail does not keep them).
     *
     * @return array [string $html, string[] $warnings]
     */
    public function prepareHtml(string $html): array
    {
        $base = self::imageBaseUrl($this->db);
        $warnings = [];
        $dropped = 0;
        $unreachable = 0;

        $resolve = function (string $value) use ($base): ?string {
            $raw = html_entity_decode($value, ENT_QUOTES | ENT_HTML5, 'UTF-8');
            if (preg_match('#^[a-z][a-z0-9+.\-]*:#i', $raw)) {
                return null;                                 // absolute (https:, mailto:, data:, ...)
            }
            if ($raw === '' || $raw[0] === '#' || $base === '') {
                return '';                                   // cannot be resolved
            }
            if (strncmp($raw, '//', 2) === 0) {
                return '';                                   // protocol-relative: other host, not supported
            }
            if ($raw[0] === '/') {
                $origin = (string)preg_replace('#^(https://[^/]+)/.*$#', '$1', $base);
                $abs = $origin . $raw;
            } else {
                $abs = $base . (string)preg_replace('#^(\./)+#', '', $raw);
            }
            return e($abs);
        };

        // Sanitised HTML: every tag was rebuilt with double-quoted attributes.
        $html = (string)preg_replace_callback('#<img\b[^>]*>#i', function (array $m) use ($resolve, &$dropped, &$unreachable): string {
            if (!preg_match('#\ssrc="([^"]*)"#i', $m[0], $src)) {
                return $m[0];
            }
            if (stripos(ltrim($src[1]), 'data:') === 0) {
                $dropped++;
                return '';
            }
            $abs = $resolve($src[1]);
            if ($abs === null) {
                return $m[0];
            }
            if ($abs === '') {
                $unreachable++;
                return '';
            }
            return str_replace($src[0], ' src="' . $abs . '"', $m[0]);
        }, $html);

        $html = (string)preg_replace_callback('#(<a\b[^>]*\shref=")([^"]*)(")#i', function (array $m) use ($resolve): string {
            $abs = $resolve($m[2]);
            return ($abs === null || $abs === '') ? $m[0] : $m[1] . $abs . $m[3];
        }, $html);

        // Comments and <meta> tags have no effect in a signature but count towards
        // Gmail's length limit.
        $html = (string)preg_replace(['#<!--.*?-->#s', '#<meta\b[^>]*>#i'], '', $html);

        if ($dropped > 0) {
            $warnings[] = t('{count} embedded picture(s) left out: Gmail does not keep pictures stored inside the signature (data: URIs). Upload them in Manage Images instead.', ['count' => $dropped]);
        }
        if ($unreachable > 0) {
            $warnings[] = t('{count} picture(s) left out: set the public address of SubSignature in the Gmail settings so Gmail can load them.', ['count' => $unreachable]);
        }
        return [trim($html), $warnings];
    }

    // ------------------------------------------------------------------
    // Planning and running
    // ------------------------------------------------------------------

    /**
     * The newest active signature per address of active users, restricted to
     * the allowed domains. Newest = latest updated_at (created_at), then the
     * higher ID - the same rule as the HCL Notes agent.
     *
     * @return array email => signature row (with username)
     */
    public function selectSignatures(string $onlyEmail = ''): array
    {
        $sql = "SELECT s.*, u.username FROM user_signatures s JOIN users u ON u.id = s.user_id
                WHERE u.is_active = 1 AND COALESCE(s.is_active, 1) <> 0 AND s.email IS NOT NULL AND s.email <> ''";
        if ($onlyEmail !== '') {
            $sql .= ' AND LOWER(s.email) = LOWER(:email)';
        }
        $sql .= ' ORDER BY COALESCE(s.updated_at, s.created_at) DESC, s.id DESC';
        $st = $this->db->prepare($sql);
        if ($onlyEmail !== '') {
            $st->bindValue(':email', $onlyEmail, SQLITE3_TEXT);
        }
        $res = $st->execute();
        $out = [];
        while ($row = $res->fetchArray(SQLITE3_ASSOC)) {
            $email = strtolower(trim((string)$row['email']));
            if (isset($out[$email]) || !$this->addressAllowed($email)) {
                continue;
            }
            $out[$email] = $row;
        }
        ksort($out);
        return $out;
    }

    /** @return array email => gmail_mailboxes row */
    public function mailboxes(): array
    {
        $out = [];
        $res = $this->db->query('SELECT * FROM gmail_mailboxes ORDER BY email');
        while ($row = $res->fetchArray(SQLITE3_ASSOC)) {
            $out[strtolower((string)$row['email'])] = $row;
        }
        return $out;
    }

    /**
     * What a run would do - computed locally, Google is NOT contacted.
     *
     * @return array list of items: email, signature_id, name, action (new|changed|unchanged|error),
     *               html, sha, api_sha, warnings[], message
     */
    public function plan(string $onlyEmail = ''): array
    {
        $boxes = $this->mailboxes();
        $items = [];
        foreach ($this->selectSignatures($onlyEmail) as $email => $sig) {
            $rendered = renderStoredSignature($sig);
            [$html, $warnings] = $this->prepareHtml($rendered);
            $item = [
                'email'        => $email,
                'signature_id' => (int)$sig['id'],
                'name'         => (string)$sig['name'],
                'html'         => $html,
                'sha'          => hash('sha256', $html),
                'api_sha'      => hash('sha256', $rendered),
                'warnings'     => $warnings,
                'message'      => '',
            ];
            $box = $boxes[$email] ?? null;
            if ($html === '') {
                $item['action'] = 'error';
                $item['message'] = t('The signature is empty after preparing it for Gmail.');
            } elseif (mb_strlen($html, 'UTF-8') > GMAIL_SIGNATURE_MAX) {
                $item['action'] = 'error';
                $item['message'] = t('The signature is longer than the {max} characters Gmail allows.', ['max' => GMAIL_SIGNATURE_MAX]);
            } elseif ($box === null || (string)$box['sent_sha256'] === '') {
                $item['action'] = 'new';
            } elseif ((string)$box['sent_sha256'] !== $item['sha'] || (int)$box['signature_id'] !== $item['signature_id']) {
                $item['action'] = 'changed';
            } else {
                $item['action'] = 'unchanged';
            }
            $items[] = $item;
        }
        return $items;
    }

    /**
     * Mailboxes SubSignature wrote to before whose signature is no longer
     * handed out (deactivated, deleted, owner deactivated, domain removed).
     * Their Gmail signature is left as it is; it can be restored.
     *
     * @return string[] addresses
     */
    public function orphanedMailboxes(): array
    {
        $current = $this->selectSignatures();
        $out = [];
        foreach ($this->mailboxes() as $email => $box) {
            if (!isset($current[$email]) && (string)$box['sent_sha256'] !== '') {
                $out[] = $email;
            }
        }
        return $out;
    }

    /**
     * Runs the synchronisation.
     *
     * @param array $opt apply (bool, default false = only report), force (bool: write even if
     *                   unchanged), only (string address), limit (int, 0 = all), deadline (unix time, 0 = none)
     * @return array ['items' => [...], 'counts' => [...], 'stopped' => string]
     */
    public function run(array $opt): array
    {
        $apply = !empty($opt['apply']);
        $force = !empty($opt['force']);
        $only  = strtolower(trim((string)($opt['only'] ?? '')));
        $limit = max(0, (int)($opt['limit'] ?? 0));
        $deadline = (int)($opt['deadline'] ?? 0);

        if ($only !== '' && !$this->addressAllowed($only)) {
            throw new GmailException(t('This address is not in one of the allowed Google Workspace domains.'), 'config');
        }
        if ($apply) {
            $this->assertReady();
        }

        $counts = ['written' => 0, 'unchanged' => 0, 'errors' => 0, 'warnings' => 0, 'pending' => 0];
        $out = [];
        $stopped = '';
        $contacted = 0;
        $connectionErrors = 0;
        $boxes = $this->mailboxes();

        foreach ($this->plan($only) as $item) {
            $needsWrite = $force || in_array($item['action'], ['new', 'changed'], true);
            if ($item['action'] === 'error') {
                $counts['errors']++;
                if ($apply) {
                    $this->recordResult($item, 'error', $item['message'], false);
                }
                $out[] = $item + ['result' => 'error'];
                continue;
            }
            if (!$needsWrite) {
                $counts['unchanged']++;
                if ($apply) {
                    // Nothing to send; only the sync badge is refreshed (local).
                    $this->recordDeviceStatus($item['signature_id'], $item['warnings'] ? 'warn' : 'ok', implode(' ', $item['warnings']), $item['api_sha']);
                }
                $out[] = $item + ['result' => 'unchanged'];
                continue;
            }
            if (!$apply) {
                $counts['pending']++;
                $out[] = $item + ['result' => 'pending'];
                continue;
            }
            if ($limit > 0 && $contacted >= $limit) {
                $stopped = 'limit';
                $counts['pending']++;
                $out[] = $item + ['result' => 'pending'];
                continue;
            }
            if ($deadline > 0 && time() >= $deadline) {
                $stopped = 'time';
                $counts['pending']++;
                $out[] = $item + ['result' => 'pending'];
                continue;
            }
            if ($connectionErrors >= 3) {
                $stopped = 'connection';
                $counts['pending']++;
                $out[] = $item + ['result' => 'pending'];
                continue;
            }

            $contacted++;
            try {
                $box = $boxes[$item['email']] ?? null;
                if ($box === null || $box['backup_saved_at'] === null) {
                    // First change of this mailbox: keep what Gmail has now.
                    $previous = $this->fetchSignature($item['email']);
                    $this->saveBackup($item['email'], $previous);
                }
                $this->writeSignature($item['email'], $item['html']);
                $connectionErrors = 0;
                $status = $item['warnings'] ? 'warn' : 'ok';
                $this->recordResult($item, $status, implode(' ', $item['warnings']), true);
                $counts['written']++;
                if ($status === 'warn') {
                    $counts['warnings']++;
                }
                $out[] = $item + ['result' => $status];
            } catch (GmailException $e) {
                if ($e->kind === 'connection') {
                    $connectionErrors++;
                }
                if ($e->kind === 'config') {
                    throw $e;
                }
                $item['message'] = $e->getMessage();
                $this->recordResult($item, 'error', $item['message'], false);
                $counts['errors']++;
                $out[] = $item + ['result' => 'error'];
            }
        }

        if ($apply) {
            setSetting($this->db, 'gmail_last_run', (string)json_encode(['time' => gmdate('Y-m-d H:i') . ' UTC', 'counts' => $counts]));
        }
        return ['items' => $out, 'counts' => $counts, 'stopped' => $stopped];
    }

    /** Reads the current Gmail signature of one address - changes nothing. */
    public function testAddress(string $email): array
    {
        $email = strtolower(trim($email));
        if (!$this->addressAllowed($email)) {
            throw new GmailException(t('This address is not in one of the allowed Google Workspace domains.'), 'config');
        }
        $this->assertReady();
        $sig = $this->fetchSignature($email);
        return ['email' => $email, 'length' => mb_strlen($sig, 'UTF-8')];
    }

    /** Puts back the signature that was in Gmail before SubSignature changed it. */
    public function restore(string $email): void
    {
        $email = strtolower(trim($email));
        $this->assertReady();
        $box = $this->mailboxes()[$email] ?? null;
        if ($box === null || $box['backup_saved_at'] === null) {
            throw new GmailException(t('There is no saved original signature for this address.'), 'local');
        }
        if (!$this->addressAllowed($email)) {
            throw new GmailException(t('This address is not in one of the allowed Google Workspace domains.'), 'config');
        }
        $this->writeSignature($email, (string)$box['backup_html']);
        $st = $this->db->prepare('DELETE FROM gmail_mailboxes WHERE email = ?');
        $st->bindValue(1, $email, SQLITE3_TEXT);
        $st->execute();
        if ((int)$box['signature_id'] > 0) {
            $st = $this->db->prepare('DELETE FROM signature_device_status WHERE signature_id = ? AND device_id = ?');
            $st->bindValue(1, (int)$box['signature_id'], SQLITE3_INTEGER);
            $st->bindValue(2, GMAIL_DEVICE_ID, SQLITE3_TEXT);
            $st->execute();
        }
    }

    /**
     * Forgets a mailbox (its Gmail signature is not touched).
     * False when SubSignature did not manage this address.
     */
    public function forget(string $email): bool
    {
        $st = $this->db->prepare('DELETE FROM gmail_mailboxes WHERE email = ?');
        $st->bindValue(1, strtolower(trim($email)), SQLITE3_TEXT);
        $st->execute();
        return $this->db->changes() > 0;
    }

    private function saveBackup(string $email, string $html): void
    {
        $st = $this->db->prepare("INSERT INTO gmail_mailboxes (email, backup_html, backup_saved_at) VALUES (:e, :h, datetime('now'))
                                  ON CONFLICT(email) DO UPDATE SET backup_html = excluded.backup_html, backup_saved_at = excluded.backup_saved_at
                                  WHERE gmail_mailboxes.backup_saved_at IS NULL");
        $st->bindValue(':e', $email, SQLITE3_TEXT);
        $st->bindValue(':h', $html, SQLITE3_TEXT);
        $st->execute();
    }

    private function recordResult(array $item, string $status, string $message, bool $written): void
    {
        $sql = "INSERT INTO gmail_mailboxes (email, signature_id, sent_sha256, last_status, last_message, synced_at)
                VALUES (:e, :id, :sha, :st, :msg, datetime('now'))
                ON CONFLICT(email) DO UPDATE SET signature_id = excluded.signature_id, last_status = excluded.last_status,
                    last_message = excluded.last_message, synced_at = excluded.synced_at"
             . ($written ? ', sent_sha256 = excluded.sent_sha256' : '');
        $st = $this->db->prepare($sql);
        $st->bindValue(':e', $item['email'], SQLITE3_TEXT);
        $st->bindValue(':id', (int)$item['signature_id'], SQLITE3_INTEGER);
        $st->bindValue(':sha', $written ? $item['sha'] : null, $written ? SQLITE3_TEXT : SQLITE3_NULL);
        $st->bindValue(':st', $status, SQLITE3_TEXT);
        $st->bindValue(':msg', cleanText($message, 300), SQLITE3_TEXT);
        $st->execute();
        $this->recordDeviceStatus((int)$item['signature_id'], $status, $message, $status === 'error' ? '' : $item['api_sha']);
    }

    /** Same row the agents write through POST /api/v1/status (device "Gmail"). */
    private function recordDeviceStatus(int $signatureId, string $status, string $message, string $sha): void
    {
        $st = $this->db->prepare('INSERT INTO signature_device_status (signature_id, device_id, status, message, agent_version, html_sha256, synced_at)
                                  SELECT id, :device, :status, :message, :version, :sha, datetime(\'now\') FROM user_signatures WHERE id = :id
                                  ON CONFLICT(signature_id, device_id) DO UPDATE SET
                                      status = excluded.status, message = excluded.message,
                                      agent_version = excluded.agent_version, html_sha256 = excluded.html_sha256,
                                      synced_at = excluded.synced_at');
        $st->bindValue(':device', GMAIL_DEVICE_ID, SQLITE3_TEXT);
        $st->bindValue(':status', $status, SQLITE3_TEXT);
        $st->bindValue(':message', cleanText($message, 300), SQLITE3_TEXT);
        $st->bindValue(':version', 'connector ' . APP_VERSION, SQLITE3_TEXT);
        $st->bindValue(':sha', $sha !== '' ? $sha : null, $sha !== '' ? SQLITE3_TEXT : SQLITE3_NULL);
        $st->bindValue(':id', $signatureId, SQLITE3_INTEGER);
        $st->execute();
    }
}

/**
 * Lock so that two runs (browser and cron) never work on the same mailboxes
 * at the same time. Returns the lock handle or null when a run is active.
 *
 * @return resource|null
 */
function gmailAcquireLock()
{
    $fh = @fopen(TMP_DIR . '/gmail-sync.lock', 'c');
    if ($fh === false) {
        return null;
    }
    if (!flock($fh, LOCK_EX | LOCK_NB)) {
        fclose($fh);
        return null;
    }
    return $fh;
}

function gmailReleaseLock($fh): void
{
    if (is_resource($fh)) {
        flock($fh, LOCK_UN);
        fclose($fh);
    }
}
