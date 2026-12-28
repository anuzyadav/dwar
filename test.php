<?php

/**
 * Run with: php test.php
 *
 * A small authenticator is built here in PHP, so every kind of forged answer can be tried.
 *
 * Developed by Anuz Yadav, https://www.instagram.com/anuzz_yadu
 */

declare(strict_types=1);

namespace Dwar;

require __DIR__ . '/dwar.php';

const ORIGIN = 'https://door.example';

/** Writes the few kinds of CBOR that a real device sends. */
function cbor(mixed $value): string
{
    $head = fn (int $kind, int $n): string => $n < 24 ? chr($kind << 5 | $n) : ($n < 256 ? chr($kind << 5 | 24) . chr($n) : chr($kind << 5 | 25) . pack('n', $n));
    if (is_int($value)) {
        return $value >= 0 ? $head(0, $value) : $head(1, -1 - $value);
    }
    if (is_string($value)) {
        return $head(preg_match('/^[a-zA-Z]{1,12}$/', $value) === 1 ? 3 : 2, strlen($value)) . $value;
    }
    $out = $head(5, count($value));
    foreach ($value as $k => $v) {
        $out .= cbor($k) . cbor($v);
    }

    return $out;
}

final class Device
{
    public string $id;
    private \OpenSSLAsymmetricKey $key;

    public function __construct(private readonly bool $rsa = false)
    {
        $this->id = random_bytes(20);
        $this->key = openssl_pkey_new($rsa ? ['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA] : ['curve_name' => 'prime256v1', 'private_key_type' => OPENSSL_KEYTYPE_EC]);
    }

    public function cose(): string
    {
        $d = openssl_pkey_get_details($this->key);

        return $this->rsa ? cbor([1 => 3, 3 => -257, -1 => $d['rsa']['n'], -2 => $d['rsa']['e']])
            : cbor([1 => 2, 3 => -7, -1 => 1, -2 => str_pad($d['ec']['x'], 32, "\0", STR_PAD_LEFT), -3 => str_pad($d['ec']['y'], 32, "\0", STR_PAD_LEFT)]);
    }

    /** @param array<string, mixed> $change */
    public function create(string $challenge, array $change = []): array
    {
        $body = str_repeat("\0", 16) . pack('n', strlen($this->id)) . $this->id . ($change['cose'] ?? $this->cose()) . ($change['extra'] ?? '');

        return [
            'clientDataJSON' => $this->client('webauthn.create', $challenge, $change),
            'attestationObject' => toBase64Url(cbor(['fmt' => 'none', 'attStmt' => [], 'authData' => $this->data(($change['flags'] ?? 5) | 0x40, $change, $body)])),
        ];
    }

    /** @param array<string, mixed> $change */
    public function get(string $challenge, array $change = []): array
    {
        $client = $this->client('webauthn.get', $challenge, $change);
        $data = $this->data($change['flags'] ?? 5, $change, '');
        openssl_sign($data . hash('sha256', fromBase64Url($client), true), $signature, $this->key, OPENSSL_ALGO_SHA256);

        return ['clientDataJSON' => $client, 'authenticatorData' => toBase64Url($data), 'signature' => toBase64Url($signature)];
    }

    private function client(string $type, string $challenge, array $change): string
    {
        return toBase64Url((string) json_encode(($change['client'] ?? []) + ['type' => $type, 'challenge' => toBase64Url($challenge), 'origin' => ORIGIN], JSON_UNESCAPED_SLASHES));
    }

    private function data(int $flags, array $change, string $body): string
    {
        return hash('sha256', $change['site'] ?? 'door.example', true) . chr($flags) . pack('N', $change['counter'] ?? 0) . $body;
    }
}

[$passed, $failed] = [0, 0];

function test(string $name, callable $body): void
{
    global $passed, $failed;
    try {
        $body();
        $passed++;
        echo "ok   {$name}\n";
    } catch (\Throwable $problem) {
        $failed++;
        echo "FAIL {$name}: {$problem->getMessage()} on line {$problem->getLine()}\n";
    }
}

function same(mixed $want, mixed $got): void
{
    if ($want !== $got) {
        throw new \LogicException('wanted ' . var_export($want, true) . ', got ' . var_export($got, true));
    }
}

function refused(string $why, callable $body): void
{
    try {
        $body();
    } catch (Refused $problem) {
        same(true, str_contains($problem->getMessage(), $why) ?: $problem->getMessage());

        return;
    }
    throw new \LogicException("it was accepted, but should fail with: {$why}");
}

$door = new Passkeys(ORIGIN, 'door.example');
$now = Passkeys::challenge();

test('reads CBOR as in the examples of RFC 8949', function (): void {
    foreach (['00' => 0, '1903e8' => 1000, '3863' => -100, '4401020304' => "\1\2\3\4", '6449455446' => 'IETF', '83010203' => [1, 2, 3], 'a201020304' => [1 => 2, 3 => 4], 'f5' => true] as $hex => $value) {
        same($value, Cbor::only((string) hex2bin((string) $hex)));
    }
});

test('refuses damaged, huge, repeated and endless CBOR', function (): void {
    foreach (['', '18', '5affffffff', '1bffffffffffffffff', 'a201020102', '9f01ff', '0000', str_repeat('81', 50) . '00'] as $hex) {
        refused('', fn () => Cbor::only((string) hex2bin($hex)));
    }
});

test('a passkey can be made and used, with both kinds of key', function () use ($door, $now): void {
    foreach ([false, true] as $rsa) {
        $device = new Device($rsa);
        $saved = $door->register($device->create($now), $now);
        same($device->id, $saved['id']);
        same(0, $door->login($device->get($now), $now, $saved['key'], 0));
    }
});

test('an answer made on a fake website is refused', function () use ($door, $now): void {
    $device = new Device();
    $key = $door->register($device->create($now), $now)['key'];
    $fake = ['client' => ['origin' => 'https://door-example.example']];
    refused('another website', fn () => $door->register($device->create($now, $fake), $now));
    refused('another website', fn () => $door->login($device->get($now, $fake), $now, $key, 0));
    refused('another website', fn () => $door->login($device->get($now, ['client' => ['crossOrigin' => true]]), $now, $key, 0));
    refused('another website', fn () => $door->login($device->get($now, ['site' => 'other.example']), $now, $key, 0));
});

test('old answers and answers of the wrong kind are refused', function () use ($door, $now): void {
    $device = new Device();
    $key = $door->register($device->create($now), $now)['key'];
    refused('old', fn () => $door->login($device->get(Passkeys::challenge()), $now, $key, 0));
    refused('old', fn () => $door->login($device->get(''), '', $key, 0));
    refused('something else', fn () => $door->login($device->get($now, ['client' => ['type' => 'webauthn.create']]), $now, $key, 0));
});

test('the device must check the person', function () use ($door, $now): void {
    foreach ([0, 1, 4] as $flags) {
        refused('check that it was you', fn () => $door->register((new Device())->create($now, ['flags' => $flags]), $now));
    }
});

test('another key or a changed answer breaks the signature', function () use ($door, $now): void {
    [$mine, $theirs] = [new Device(), new Device()];
    $key = $door->register($mine->create($now), $now)['key'];
    refused('signature', fn () => $door->login($theirs->get($now), $now, $key, 0));
    $answer = $mine->get($now);
    $data = fromBase64Url($answer['authenticatorData']);
    $data[36] = "\x09";
    refused('signature', fn () => $door->login(['authenticatorData' => toBase64Url($data)] + $answer, $now, $key, 0));
});

test('a copied passkey is noticed by its counter', function () use ($door, $now): void {
    $device = new Device();
    $key = $door->register($device->create($now), $now)['key'];
    same(8, $door->login($device->get($now, ['counter' => 8]), $now, $key, 7));
    foreach ([7, 3, 0] as $counter) {
        refused('copied', fn () => $door->login($device->get($now, ['counter' => $counter]), $now, $key, 7));
    }
});

test('weak, broken and unknown keys are refused', function () use ($door, $now): void {
    $off = cbor([1 => 2, 3 => -7, -1 => 1, -2 => str_repeat("\1", 32), -3 => str_repeat("\1", 32)]);
    refused('not valid', fn () => $door->register((new Device())->create($now, ['cose' => $off]), $now));
    refused('not supported', fn () => $door->register((new Device())->create($now, ['cose' => cbor([1 => 1, 3 => -8, -1 => 6])]), $now));
    refused('extra data', fn () => $door->register((new Device())->create($now, ['extra' => "\0"]), $now));
});

test('accounts keep one owner for each passkey and one winner for each counter', function (): void {
    $accounts = new Accounts(new \PDO('sqlite::memory:'));
    $key = ['id' => 'abc', 'key' => 'pem', 'counter' => 1];
    $accounts->add('p1', 'Anuz', $key);
    refused('already in use', fn () => $accounts->add('p2', 'Other', $key));
    same(null, $accounts->person('p2'));
    $accounts->used(toBase64Url('abc'), 1, 2);
    refused('try again', fn () => $accounts->used(toBase64Url('abc'), 1, 2));
    same(['Anuz', 1], [$accounts->person('p1')['name'], $accounts->person('p1')['passkeys']]);
});

echo "\n{$passed} passed, {$failed} failed\n";
exit($failed === 0 ? 0 : 1);
