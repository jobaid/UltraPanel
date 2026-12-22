<?php

declare(strict_types=1);

/*
 * Minimal stand-ins for the FOSSBilling classes the UltraPanel manager uses, for tests only.
 * Written from FOSSBilling's public Server_Manager interface (Apache-2.0); they store values
 * and send HTTP with PHP streams in place of the Symfony client. Never load them in
 * FOSSBilling itself.
 */

class Server_Exception extends Exception
{
}

final class TestLog
{
    public function __call(string $level, array $args): void
    {
        fwrite(STDERR, "[$level] " . ($args[0] ?? '') . PHP_EOL);
    }
}

final class TestResponse
{
    public function __construct(private int $status, private string $body)
    {
    }

    public function getStatusCode(): int
    {
        return $this->status;
    }

    public function getContent(bool $throw = true): string
    {
        return $this->body;
    }
}

/** Sends a request with PHP streams; the subset of Symfony's HttpClient the manager calls. */
final class TestHttpClient
{
    public function request(string $method, string $url, array $options = []): TestResponse
    {
        $lines = [];
        foreach ($options['headers'] ?? [] as $k => $v) {
            $lines[] = "$k: $v";
        }
        $ctx = stream_context_create(['http' => [
            'method' => $method,
            'header' => implode("\r\n", $lines),
            'content' => $options['body'] ?? '',
            'timeout' => $options['timeout'] ?? 30,
            'ignore_errors' => true,
        ]]);
        $body = @file_get_contents($url, false, $ctx);
        if ($body === false) {
            throw new RuntimeException("request to $url failed");
        }
        $status = 0;
        foreach ($http_response_header ?? [] as $h) {
            if (preg_match('#^HTTP/\S+\s+(\d{3})#', $h, $m)) {
                $status = (int) $m[1];
            }
        }

        return new TestResponse($status, $body);
    }
}

abstract class Server_Manager
{
    protected array $_config = [];

    public function __construct(array $options)
    {
        $this->_config = $options;
        $this->init();
    }

    protected function init()
    {
    }

    public function getLog(): TestLog
    {
        return new TestLog();
    }

    public function getHttpClient(): TestHttpClient
    {
        return new TestHttpClient();
    }
}

final class Server_Client
{
    private ?string $email = null;

    public function getEmail(): ?string
    {
        return $this->email;
    }

    public function setEmail(?string $email): static
    {
        $this->email = $email;

        return $this;
    }
}

final class Server_Package
{
    private ?string $name = null;
    private array $custom = [];

    public function getName(): ?string
    {
        return $this->name;
    }

    public function setName(?string $name): static
    {
        $this->name = $name;

        return $this;
    }

    public function getCustomValue(string $param): ?string
    {
        return $this->custom[$param] ?? null;
    }

    public function setCustomValue(string $param, ?string $value): static
    {
        $this->custom[$param] = $value;

        return $this;
    }
}

final class Server_Account
{
    private ?string $username = null;
    private ?string $password = null;
    private ?string $domain = null;
    private ?Server_Client $client = null;
    private ?Server_Package $package = null;
    private bool $reseller = false;
    private ?bool $suspended = null;

    public function getUsername(): ?string { return $this->username; }
    public function setUsername(?string $v): static { $this->username = $v; return $this; }
    public function getPassword(): ?string { return $this->password; }
    public function setPassword(?string $v): static { $this->password = $v; return $this; }
    public function getDomain(): ?string { return $this->domain; }
    public function setDomain(?string $v): static { $this->domain = $v; return $this; }
    public function getClient(): ?Server_Client { return $this->client; }
    public function setClient(?Server_Client $v): static { $this->client = $v; return $this; }
    public function getPackage(): Server_Package { return $this->package; }
    public function setPackage(?Server_Package $v): static { $this->package = $v; return $this; }
    public function getReseller(): bool { return $this->reseller; }
    public function setReseller(bool $v): static { $this->reseller = $v; return $this; }
    public function getSuspended(): ?bool { return $this->suspended; }
    public function setSuspended(bool $v): static { $this->suspended = $v; return $this; }
}
