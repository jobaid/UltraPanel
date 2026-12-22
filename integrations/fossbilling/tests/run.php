<?php

declare(strict_types=1);

/*
 * Runs the UltraPanel server manager against a running panel, without FOSSBilling.
 *
 * stubs.php has small stand-ins for the FOSSBilling classes the manager uses (written from
 * FOSSBilling's public interface; they hold values and send HTTP, nothing more).
 *
 *   OP_HOST=127.0.0.1 OP_PORT=18080 OP_INTEGRATION=<id> OP_KEY=opbk_... OP_PLAN=Std \
 *   php integrations/fossbilling/tests/run.php
 *
 * Without OP_INTEGRATION it only checks the signature against the known vector.
 */

require __DIR__ . '/stubs.php';
require __DIR__ . '/../UltraPanel.php';

$failures = 0;
function check(bool $ok, string $what): void
{
    global $failures;
    echo ($ok ? 'ok   ' : 'FAIL ') . $what . PHP_EOL;
    if (!$ok) {
        $failures++;
    }
}

function expectError(callable $f, string $contains, string $what): void
{
    try {
        $f();
        check(false, $what . ' (no error)');
    } catch (Server_Exception $e) {
        check(str_contains($e->getMessage(), $contains), $what . ': ' . $e->getMessage());
    }
}

// The same vector as internal/billingsig (computed there with openssl).
check(
    Server_Manager_UltraPanel::signature('test-key', 1700000000, 'nonce-0123456789', 'POST', '/api/v1/provisioning/accounts', '{"external_id":"abc"}')
        === 't=1700000000,n=nonce-0123456789,v1=75d1e296bf0dea39eabd1fb7daf1f7bcb64d24a567464da8617c56ca6faa7cca',
    'signature matches the Go vector'
);

$id = getenv('OP_INTEGRATION') ?: '';
if ($id === '') {
    exit($failures === 0 ? 0 : 1);
}

$options = [
    'host' => getenv('OP_HOST') ?: '127.0.0.1',
    'port' => getenv('OP_PORT') ?: null,
    'secure' => getenv('OP_SECURE') === '1',
    'username' => $id,
    'accesshash' => getenv('OP_KEY') ?: '',
];
$m = new Server_Manager_UltraPanel($options);

expectError(fn () => new Server_Manager_UltraPanel(['host' => 'x', 'username' => $id, 'accesshash' => 'nope']),
    'billing key', 'init refuses a key without opbk_');
check($m->testConnection(), 'testConnection');
expectError(fn () => (new Server_Manager_UltraPanel(['accesshash' => 'opbk_' . str_repeat('A', 43)] + $options))->testConnection(),
    'Bad signature', 'a wrong key is refused');

$user = $m->generateUsername('9Shop-Example.COM');
check((bool) preg_match('/^[a-z][a-z0-9]{2,30}$/', $user), "generateUsername gives a valid name ($user)");

$plan = getenv('OP_PLAN') ?: 'Std';
$client = (new Server_Client())->setEmail('buyer@example.net');
$package = (new Server_Package())->setName($plan);
$account = (new Server_Account())->setUsername($user)->setPassword('Billing-Pass-123')->setDomain('shop-' . $user . '.example')
    ->setClient($client)->setPackage($package)->setReseller(false);

check($m->createAccount($account), 'createAccount');
check($m->createAccount($account), 'createAccount again (a retry) succeeds');
check($m->synchronizeAccount($account)->getSuspended() === false, 'synchronizeAccount: not suspended');

check($m->suspendAccount($account), 'suspendAccount');
check($m->suspendAccount($account), 'suspendAccount again');
check($m->synchronizeAccount($account)->getSuspended() === true, 'synchronizeAccount: suspended');
check($m->unsuspendAccount($account), 'unsuspendAccount');
check($m->synchronizeAccount($account)->getSuspended() === false, 'synchronizeAccount: lifted');

$alt = getenv('OP_PLAN2') ?: '';
if ($alt !== '') {
    check($m->changeAccountPackage($account, (new Server_Package())->setName($alt)), "changeAccountPackage to $alt");
}
expectError(fn () => $m->changeAccountPackage($account, (new Server_Package())->setName('No Such Plan')), 'No plan named',
    'changeAccountPackage to a missing plan');
check($m->changeAccountPassword($account, 'Another-Pass-456'), 'changeAccountPassword');
expectError(fn () => $m->changeAccountPassword($account, 'short'), 'at least 8', 'a short password is refused');
expectError(fn () => $m->changeAccountDomain($account, 'other.example'), 'Change sites in UltraPanel', 'changeAccountDomain is refused');

$url = $m->getLoginUrl($account);
check((bool) preg_match('#/login/link/[A-Za-z0-9_-]{43}$#', $url), "getLoginUrl gives a login link ($url)");
check(str_ends_with($m->getLoginUrl(null), '/login'), 'getLoginUrl without an account');
file_put_contents(sys_get_temp_dir() . '/ultrapanel-login-link.txt', $url);

$other = (clone $account)->setUsername('nosuch' . random_int(1000, 9999));
expectError(fn () => $m->suspendAccount($other), "didn't create it", 'suspend an unknown service');
expectError(fn () => $m->createAccount((clone $account)->setReseller(true)), 'reseller', 'reseller accounts are refused');

if (getenv('OP_KEEP') !== '1') {
    check($m->cancelAccount($account), 'cancelAccount');
    check($m->cancelAccount($account), 'cancelAccount again');
    expectError(fn () => $m->suspendAccount($account), 'terminated', 'suspend after cancel');
}

echo $failures === 0 ? "all passed\n" : "$failures failed\n";
exit($failures === 0 ? 0 : 1);
