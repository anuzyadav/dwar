<?php

/**
 * The demo site. Run it with: php -S localhost:8000 -t public public/index.php
 *
 * Developed by Anuz Yadav, https://www.instagram.com/anuzz_yadu
 */

declare(strict_types=1);

namespace Dwar;

use PDO;

require dirname(__DIR__) . '/dwar.php';

$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
if (PHP_SAPI === 'cli-server' && $path !== '/' && is_file(__DIR__ . $path) && $path !== '/index.php') {
    return false;
}

// Set DWAR_ORIGIN on a real server. It must never come from the request.
$origin = getenv('DWAR_ORIGIN') ?: 'http://localhost:8000';
$site = (string) parse_url($origin, PHP_URL_HOST);
$secure = str_starts_with($origin, 'https://');

header("Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('Cache-Control: no-store');
header_remove('X-Powered-By');

if ($path === '/') {
    header('Content-Type: text/html; charset=utf-8');
    readfile(__DIR__ . '/page.html');
    return true;
}

session_name($secure ? '__Host-dwar' : 'dwar');
session_start(['cookie_httponly' => true, 'cookie_samesite' => 'Strict', 'cookie_secure' => $secure, 'cookie_path' => '/', 'use_strict_mode' => true]);

function reply(mixed $data, int $status = 200): void
{
    http_response_code($status);
    header('Content-Type: application/json');
    echo json_encode($data, JSON_THROW_ON_ERROR);
}

/** Each challenge works once and for five minutes. */
function takeChallenge(string $for): string
{
    $saved = $_SESSION['challenge'] ?? null;
    unset($_SESSION['challenge']);

    return is_array($saved) && $saved['for'] === $for && $saved['until'] > time() ? $saved['bytes'] : throw new Refused('That took too long. Please try again.');
}

function giveChallenge(string $for): string
{
    $bytes = Passkeys::challenge();
    $_SESSION['challenge'] = ['for' => $for, 'bytes' => $bytes, 'until' => time() + 300];

    return toBase64Url($bytes);
}

try {
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        throw new Refused('Only POST is allowed here.');
    }
    if (($_SERVER['HTTP_ORIGIN'] ?? '') !== $origin || !str_starts_with($_SERVER['CONTENT_TYPE'] ?? '', 'application/json')) {
        throw new Refused('This request came from another website.');
    }
    $input = json_decode((string) file_get_contents('php://input', length: 100_000), true);
    $input = is_array($input) ? $input : [];
    $accounts = new Accounts(new PDO('sqlite:' . (getenv('DWAR_DB') ?: dirname(__DIR__) . '/dwar.db')));
    $passkeys = new Passkeys($origin, $site);
    $me = isset($_SESSION['person']) ? $accounts->person($_SESSION['person']) : null;

    switch ($path) {
        case '/api/me':
            reply(['me' => $me === null ? null : ['name' => $me['name'], 'passkeys' => $me['passkeys']]]);
            break;

        case '/api/register/start':
            $name = is_string($input['name'] ?? null) ? trim($input['name']) : '';
            $name = $me['name'] ?? $name;
            if ($name === '' || mb_strlen($name) > 40) {
                throw new Refused('Type a name of up to 40 letters.');
            }
            // The person is a random number, so nobody can ask the site who has an account.
            $_SESSION['new'] = ['id' => $me['id'] ?? toBase64Url(random_bytes(16)), 'name' => $name];
            reply(['publicKey' => [
                'challenge' => giveChallenge('register'),
                'rp' => ['id' => $site, 'name' => 'Dwar'],
                'user' => ['id' => $_SESSION['new']['id'], 'name' => $name, 'displayName' => $name],
                'pubKeyCredParams' => [['type' => 'public-key', 'alg' => -7], ['type' => 'public-key', 'alg' => -257]],
                'authenticatorSelection' => ['residentKey' => 'required', 'userVerification' => 'required'],
                'timeout' => 300_000,
            ]]);
            break;

        case '/api/register/finish':
            $challenge = takeChallenge('register');
            $new = $_SESSION['new'] ?? throw new Refused('Please start again.');
            $accounts->add($new['id'], $new['name'], $passkeys->register($input, $challenge));
            unset($_SESSION['new']);
            session_regenerate_id(true);
            $_SESSION['person'] = $new['id'];
            reply(['ok' => true]);
            break;

        case '/api/login/start':
            reply(['publicKey' => ['challenge' => giveChallenge('login'), 'rpId' => $site, 'userVerification' => 'required', 'timeout' => 300_000]]);
            break;

        case '/api/login/finish':
            $challenge = takeChallenge('login');
            $id = toBase64Url(fromBase64Url($input['id'] ?? null));
            $passkey = $accounts->passkey($id) ?? throw new Refused('This site does not know that passkey.');
            if (isset($input['userHandle']) && $input['userHandle'] !== $passkey['person']) {
                throw new Refused('This passkey belongs to someone else.');
            }
            $accounts->used($id, $passkey['counter'], $passkeys->login($input, $challenge, $passkey['public_key'], $passkey['counter']));
            session_regenerate_id(true);
            $_SESSION['person'] = $passkey['person'];
            reply(['ok' => true]);
            break;

        case '/api/logout':
            $_SESSION = [];
            session_regenerate_id(true);
            reply(['ok' => true]);
            break;

        default:
            reply(['error' => 'There is nothing here.'], 404);
    }
} catch (Refused $problem) {
    reply(['error' => $problem->getMessage()], 400);
} catch (\Throwable $problem) {
    error_log((string) $problem);
    reply(['error' => 'Something went wrong on the server.'], 500);
}
