<?php

declare(strict_types=1);

/**
 * UltraPanel server manager for FOSSBilling.
 *
 * Install: copy this file to FOSSBilling's library/Server/Manager/UltraPanel.php, then in
 * FOSSBilling add a server of type "UltraPanel" with the settings the panel's Billing page
 * shows: hostname, secure connection, Username = integration id, Access hash = billing key.
 *
 * Each FOSSBilling hosting order becomes one UltraPanel account. The order's username is the
 * account's service id, so every call is idempotent and FOSSBilling can retry safely.
 * The FOSSBilling hosting plan name must match an UltraPanel plan name, or the plan can set a
 * custom value "ultrapanel_plan" (and optionally "ultrapanel_node" to pin a web server).
 *
 * Requests are signed: X-UltraPanel-Signature: t=<unix>,n=<nonce>,v1=hex(HMAC-SHA256(key,
 * "<t>\n<nonce>\n<METHOD>\n<path>\n<body>")), with the integration id in
 * X-UltraPanel-Integration. The nonce is new for every request, so the panel can refuse
 * replays while a quick retry of the same call still goes through.
 */
class Server_Manager_UltraPanel extends Server_Manager
{
    private const API = '/api/v1/provisioning';

    public static function getForm(): array
    {
        return [
            'label' => 'UltraPanel',
            'form' => [
                'credentials' => [
                    'fields' => [
                        [
                            'name' => 'username',
                            'type' => 'text',
                            'label' => 'Integration id',
                            'placeholder' => 'Shown on the UltraPanel Billing page',
                            'required' => true,
                        ],
                        [
                            'name' => 'accesshash',
                            'type' => 'text',
                            'label' => 'Billing key',
                            'placeholder' => 'opbk_… (shown once when you create or rotate it)',
                            'required' => true,
                            'secret' => true,
                        ],
                    ],
                ],
            ],
        ];
    }

    public static function getSecretFields(): array
    {
        return ['accesshash'];
    }

    public function init(): void
    {
        if (trim((string) ($this->_config['host'] ?? '')) === '') {
            throw new Server_Exception('Enter the UltraPanel hostname in the server settings.');
        }
        if (!preg_match('/^[0-9a-f-]{36}$/', (string) ($this->_config['username'] ?? ''))) {
            throw new Server_Exception('Enter the UltraPanel integration id as the username.');
        }
        if (!str_starts_with((string) ($this->_config['accesshash'] ?? ''), 'opbk_')) {
            throw new Server_Exception('Enter the UltraPanel billing key (it starts with opbk_) as the access hash.');
        }
    }

    // ───────────────────────────── links

    public function getLoginUrl(?Server_Account $account = null): string
    {
        if ($account === null || $account->getUsername() === null) {
            return $this->baseUrl() . '/login';
        }
        try {
            $reply = $this->call('POST', '/accounts/' . rawurlencode($account->getUsername()) . '/login-link');

            return (string) $reply['url'];
        } catch (Throwable $e) {
            // A failed link shouldn't break the client area: fall back to the sign-in page.
            $this->getLog()->warning('UltraPanel login link failed: ' . $e->getMessage());

            return $this->baseUrl() . '/login';
        }
    }

    public function getResellerLoginUrl(?Server_Account $account = null): string
    {
        return $this->baseUrl() . '/login';
    }

    // ───────────────────────────── lifecycle

    public function testConnection(): bool
    {
        $this->call('GET', '/ping');

        return true;
    }

    public function generateUsername(string $domain): string
    {
        // UltraPanel usernames: 3–31 lowercase letters and digits, starting with a letter.
        $prefix = strtolower((string) preg_replace('/[^A-Za-z0-9]/', '', (string) ($this->_config['config']['userprefix'] ?? '')));
        $base = strtolower((string) preg_replace('/[^A-Za-z0-9]/', '', $domain));
        $name = substr($prefix . $base, 0, 8);
        if ($name === '' || !ctype_alpha($name[0])) {
            $name = 'u' . substr($name, 0, 7);
        }

        return $name . random_int(100, 999);
    }

    public function createAccount(Server_Account $account): bool
    {
        $this->refuseReseller($account);
        $client = $account->getClient();
        $package = $account->getPackage();
        $body = [
            'external_id' => (string) $account->getUsername(),
            'username' => strtolower((string) $account->getUsername()),
            'email' => $client?->getEmail() ?? '',
            'password' => (string) $account->getPassword(),
            'plan' => $package->getCustomValue('ultrapanel_plan') ?: (string) $package->getName(),
            'node' => $package->getCustomValue('ultrapanel_node') ?: '',
            'domain' => (string) $account->getDomain(),
        ];
        $reply = $this->call('POST', '/accounts', $body);
        $site = $reply['site']['status'] ?? 'none';
        if ($site === 'skipped') {
            $this->getLog()->warning('UltraPanel created the account but not its site: ' . ($reply['site']['reason'] ?? ''));
        }

        return true;
    }

    public function synchronizeAccount(Server_Account $account): Server_Account
    {
        $reply = $this->call('GET', '/accounts/' . rawurlencode((string) $account->getUsername()));
        $copy = clone $account;
        $copy->setSuspended(($reply['account']['status'] ?? '') === 'suspended');

        return $copy;
    }

    public function suspendAccount(Server_Account $account): bool
    {
        $this->call('POST', $this->path($account, '/suspend'), ['reason' => 'Suspended by billing.']);

        return true;
    }

    public function unsuspendAccount(Server_Account $account): bool
    {
        $this->call('POST', $this->path($account, '/unsuspend'));

        return true;
    }

    public function cancelAccount(Server_Account $account): bool
    {
        $this->call('DELETE', $this->path($account));

        return true;
    }

    public function changeAccountPassword(Server_Account $account, string $newPassword): bool
    {
        $this->call('PUT', $this->path($account, '/password'), ['password' => $newPassword]);

        return true;
    }

    public function changeAccountPackage(Server_Account $account, Server_Package $package): bool
    {
        $this->call('PUT', $this->path($account, '/plan'),
            ['plan' => $package->getCustomValue('ultrapanel_plan') ?: (string) $package->getName()]);

        return true;
    }

    public function changeAccountUsername(Server_Account $account, string $newUsername): bool
    {
        throw new Server_Exception('UltraPanel usernames can\'t be changed: the username is also the Linux user.');
    }

    public function changeAccountDomain(Server_Account $account, string $newDomain): bool
    {
        throw new Server_Exception('Change sites in UltraPanel: an account can have several, and the order\'s domain is only its first.');
    }

    public function changeAccountIp(Server_Account $account, string $newIp): bool
    {
        throw new Server_Exception('UltraPanel assigns addresses per server; an account\'s IP can\'t be changed.');
    }

    // ───────────────────────────── HTTP

    private function refuseReseller(Server_Account $account): void
    {
        if ($account->getReseller()) {
            throw new Server_Exception('UltraPanel reseller accounts aren\'t available through billing yet.');
        }
    }

    private function path(Server_Account $account, string $suffix = ''): string
    {
        return '/accounts/' . rawurlencode((string) $account->getUsername()) . $suffix;
    }

    private function baseUrl(): string
    {
        $scheme = ($this->_config['secure'] ?? false) ? 'https' : 'http';
        $port = $this->_config['port'] ?? null;
        $port = ($port !== null && $port !== '' && (int) $port > 0) ? ':' . (int) $port : '';

        return $scheme . '://' . trim((string) $this->_config['host'], '/') . $port;
    }

    /** The signature header for a request (public so tests can check it against a known vector). */
    public static function signature(string $key, int $time, string $nonce, string $method, string $uri, string $body): string
    {
        return 't=' . $time . ',n=' . $nonce . ',v1='
            . hash_hmac('sha256', $time . "\n" . $nonce . "\n" . $method . "\n" . $uri . "\n" . $body, $key);
    }

    /**
     * Sends a signed request and returns the decoded JSON reply.
     *
     * @throws Server_Exception with the panel's own error message
     */
    private function call(string $method, string $path, ?array $body = null): array
    {
        $uri = self::API . $path;
        $json = $body === null ? '' : json_encode($body, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        $headers = [
            'Accept' => 'application/json',
            'X-UltraPanel-Integration' => (string) $this->_config['username'],
            'X-UltraPanel-Signature' => self::signature((string) $this->_config['accesshash'], time(),
                rtrim(strtr(base64_encode(random_bytes(16)), '+/', '-_'), '='), $method, $uri, $json),
        ];
        if ($json !== '') {
            $headers['Content-Type'] = 'application/json';
        }
        try {
            $response = $this->getHttpClient()->request($method, $this->baseUrl() . $uri, [
                'headers' => $headers,
                'body' => $json,
                'timeout' => 30,
            ]);
            $status = $response->getStatusCode();
            $content = $response->getContent(false);
        } catch (Throwable $e) {
            throw new Server_Exception('Couldn\'t reach UltraPanel: ' . $e->getMessage());
        }
        $reply = json_decode($content, true);
        if (!is_array($reply)) {
            throw new Server_Exception('UltraPanel sent an unexpected reply (HTTP ' . $status . ').');
        }
        if ($status >= 400) {
            throw new Server_Exception('UltraPanel: ' . ($reply['error'] ?? ('HTTP ' . $status)));
        }

        return $reply;
    }
}
