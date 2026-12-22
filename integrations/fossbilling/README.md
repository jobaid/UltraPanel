# FOSSBilling server manager (Phase 3, ADR-006, ADR-016)

`UltraPanel.php` is a FOSSBilling hosting "server manager". FOSSBilling calls it when an order
is activated, suspended, cancelled and so on; it turns each call into a signed request to
UltraPanel's provisioning API. It was written from FOSSBilling's public (Apache-2.0)
`Server_Manager` interface, not from any other panel's module.

## Install

1. In UltraPanel, open **Billing**, create an integration (name "FOSSBilling", optionally the
   billing server's IP address). Copy the settings it shows; the key is shown once.
2. Copy `UltraPanel.php` to FOSSBilling's `library/Server/Manager/UltraPanel.php`.
3. In FOSSBilling, add a hosting server of type **UltraPanel**: hostname, port (if not 443),
   secure connection, **Username** = the integration id, **Access hash** = the billing key
   (`opbk_…`). "Test connection" calls `GET /ping`.
4. Name each FOSSBilling hosting plan like an UltraPanel plan (case doesn't matter), or give it
   a custom value `ultrapanel_plan`. A custom value `ultrapanel_node` pins a web server; without
   it UltraPanel picks the ready web server with the fewest accounts.

## What each call does

| FOSSBilling | UltraPanel |
| --- | --- |
| testConnection | `GET /api/v1/provisioning/ping` |
| createAccount | `POST /api/v1/provisioning/accounts` (the order's domain becomes the first site) |
| synchronizeAccount | `GET /api/v1/provisioning/accounts/{username}` |
| suspendAccount / unsuspendAccount | `POST …/accounts/{username}/suspend` / `…/unsuspend` |
| changeAccountPackage | `PUT …/accounts/{username}/plan` |
| changeAccountPassword | `PUT …/accounts/{username}/password` |
| getLoginUrl | `POST …/accounts/{username}/login-link` → a single-use, 15-minute link |
| cancelAccount | `DELETE …/accounts/{username}` (terminates the account) |
| changeAccountUsername / Domain / Ip | refused with a clear message |

FOSSBilling's `Server_Account` carries no order id, so the order's **username** is the
service id. Every call is idempotent: a retry after a timeout returns the same account, and
suspending a suspended account or cancelling a cancelled one succeeds. Reseller orders are
refused: UltraPanel has resellers, but billing can't create them yet (admins do, on **Resellers**).

## Signing

Each request carries:

```
X-UltraPanel-Integration: <integration id>
X-UltraPanel-Signature:   t=<unix seconds>,n=<nonce>,v1=<hex HMAC-SHA256(key, message)>
message = "<t>\n<nonce>\n<METHOD>\n<path and query>\n<body>"
```

The nonce is 16–64 random characters (`[A-Za-z0-9_-]`), new for every request. UltraPanel
refuses requests more than 5 minutes from its clock and any nonce it has already seen, so a
captured request can't be replayed. Signing the method and path stops a signature for one
call being used for another. Any language can sign; for example with a shell:

```sh
T=$(date +%s); N=$(openssl rand -hex 12)
S=$(printf '%s\n%s\n%s\n%s\n%s' "$T" "$N" GET /api/v1/provisioning/ping "" | openssl dgst -sha256 -hmac "$KEY" | sed 's/.*= //')
curl -H "X-UltraPanel-Integration: $ID" -H "X-UltraPanel-Signature: t=$T,n=$N,v1=$S" https://panel.example.com/api/v1/provisioning/ping
```

## Tests

`tests/run.php` runs the manager without FOSSBilling: `tests/stubs.php` has small stand-ins
for the FOSSBilling classes it uses. It passes on PHP 8.4 against a live panel (25 checks: a
whole order with retries, plan and password changes, refusals, a login link and cancellation);
it needs only PHP's standard `hash`, `json`, `random` and `ctype` extensions. It always checks the signature against the vector in
`internal/billingsig`; with a panel to talk to it runs a whole order:

```sh
php integrations/fossbilling/tests/run.php
OP_HOST=127.0.0.1 OP_PORT=18080 OP_INTEGRATION=<id> OP_KEY=opbk_… OP_PLAN=Starter OP_PLAN2=Business \
  php integrations/fossbilling/tests/run.php
```
