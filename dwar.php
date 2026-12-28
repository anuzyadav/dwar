<?php

/**
 * Dwar: sign in with a passkey instead of a password.
 *
 * This file checks passkeys by the WebAuthn standard, with nothing but PHP and OpenSSL.
 * Section numbers point to https://www.w3.org/TR/webauthn-3/
 *
 * Developed by Anuz Yadav, https://www.instagram.com/anuzz_yadu
 */

declare(strict_types=1);

namespace Dwar;

use PDO;
use RuntimeException;

/** Something about the request is wrong. The message is safe to show. */
final class Refused extends RuntimeException
{
}

function toBase64Url(string $bytes): string
{
    return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
}

function fromBase64Url(mixed $text): string
{
    $bytes = is_string($text) && preg_match('/^[\w-]*$/D', $text) === 1 ? base64_decode(strtr($text, '-_', '+/'), true) : false;

    return $bytes === false ? throw new Refused('The request is damaged.') : $bytes;
}

/** Reads CBOR (RFC 8949), the compact format that security keys speak. Only the parts that passkeys use. */
final class Cbor
{
    private int $at = 0;

    private function __construct(private readonly string $bytes)
    {
    }

    /** @return array{mixed, int} the first value and how many bytes it took */
    public static function first(string $bytes): array
    {
        $reader = new self($bytes);
        $value = $reader->value(0);

        return [$value, $reader->at];
    }

    public static function only(string $bytes): mixed
    {
        [$value, $used] = self::first($bytes);

        return $used === strlen($bytes) ? $value : throw new Refused('There is extra data after the key.');
    }

    private function take(int $count): string
    {
        if ($count < 0 || $count > strlen($this->bytes) - $this->at) {
            throw new Refused('The data ends too early.');
        }
        $part = substr($this->bytes, $this->at, $count);
        $this->at += $count;

        return $part;
    }

    private function value(int $depth): mixed
    {
        if ($depth > 8) {
            throw new Refused('The data is nested too deeply.');
        }
        $first = ord($this->take(1));
        [$kind, $small] = [$first >> 5, $first & 31];
        if ($small > 27) {
            throw new Refused('This kind of data is not used by passkeys.');
        }
        $number = $small < 24 ? $small : hexdec(bin2hex($this->take(1 << ($small - 24))));
        if (!is_int($number)) {
            throw new Refused('A number is too large.');
        }

        return match ($kind) {
            0 => $number,
            1 => -1 - $number,
            2, 3 => $this->take($number),
            4 => $this->list($number, $depth),
            5 => $this->map($number, $depth),
            7 => match ($small) {
                20 => false,
                21 => true,
                22 => null,
                default => throw new Refused('This kind of data is not used by passkeys.'),
            },
            default => throw new Refused('This kind of data is not used by passkeys.'),
        };
    }

    /** @return list<mixed> */
    private function list(int $count, int $depth): array
    {
        $list = [];
        while ($count-- > 0) {
            $list[] = $this->value($depth + 1);
        }

        return $list;
    }

    /** @return array<int|string, mixed> */
    private function map(int $count, int $depth): array
    {
        $map = [];
        while ($count-- > 0) {
            $key = $this->value($depth + 1);
            if (!is_int($key) && !is_string($key) || array_key_exists($key, $map)) {
                throw new Refused('A map has a key that is not allowed.');
            }
            $map[$key] = $this->value($depth + 1);
        }

        return $map;
    }
}

/** Turns the public key of an authenticator (COSE, RFC 9053) into one that OpenSSL can read. */
final class PublicKey
{
    public static function toPem(string $cose): string
    {
        $key = Cbor::only($cose);
        if (!is_array($key)) {
            throw new Refused('The public key is damaged.');
        }
        $der = match ([$key[1] ?? null, $key[3] ?? null]) {
            [2, -7] => self::es256($key),
            [3, -257] => self::rs256($key),
            default => throw new Refused('This passkey uses a kind of key that is not supported.'),
        };
        $pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----\n";
        // OpenSSL also checks that the point is on the curve.
        if (openssl_pkey_get_public($pem) === false) {
            throw new Refused('The public key is not valid.');
        }

        return $pem;
    }

    /** @param array<int|string, mixed> $key */
    private static function es256(array $key): string
    {
        [$curve, $x, $y] = [$key[-1] ?? null, $key[-2] ?? null, $key[-3] ?? null];
        if ($curve !== 1 || !is_string($x) || !is_string($y) || strlen($x) !== 32 || strlen($y) !== 32) {
            throw new Refused('The public key is damaged.');
        }

        // SEQUENCE { SEQUENCE { ecPublicKey, prime256v1 }, BIT STRING { 04, x, y } }
        return (string) hex2bin('3059301306072a8648ce3d020106082a8648ce3d030107034200') . "\x04{$x}{$y}";
    }

    /** @param array<int|string, mixed> $key */
    private static function rs256(array $key): string
    {
        [$n, $e] = [$key[-1] ?? null, $key[-2] ?? null];
        if (!is_string($n) || !is_string($e) || strlen($n) < 256 || $e === '') {
            throw new Refused('The public key is damaged.');
        }
        $numbers = self::der(0x30, self::der(0x02, "\0{$n}") . self::der(0x02, ord($e[0]) > 127 ? "\0{$e}" : $e));

        return self::der(0x30, (string) hex2bin('300d06092a864886f70d0101010500') . self::der(0x03, "\0{$numbers}"));
    }

    private static function der(int $tag, string $body): string
    {
        $size = strlen($body);
        $length = $size < 128 ? chr($size) : ($size < 256 ? "\x81" . chr($size) : "\x82" . pack('n', $size));

        return chr($tag) . $length . $body;
    }
}

/** What the authenticator says about itself, section 6.1. */
final class AuthenticatorData
{
    private function __construct(
        public readonly string $siteHash,
        public readonly bool $present,
        public readonly bool $verified,
        public readonly int $counter,
        public readonly ?string $id,
        public readonly ?string $key,
    ) {
    }

    public static function read(string $bytes): self
    {
        if (strlen($bytes) < 37) {
            throw new Refused('The answer from the passkey is too short.');
        }
        $flags = ord($bytes[32]);
        $rest = substr($bytes, 37);
        $id = $key = null;
        if (($flags & 0x40) !== 0) {
            if (strlen($rest) < 18) {
                throw new Refused('The answer from the passkey is too short.');
            }
            $size = ord($rest[16]) << 8 | ord($rest[17]);
            $id = substr($rest, 18, $size);
            if ($size === 0 || $size > 1023 || strlen($id) !== $size) {
                throw new Refused('The passkey has a name that is not valid.');
            }
            $rest = substr($rest, 18 + $size);
            $used = Cbor::first($rest)[1];
            $key = substr($rest, 0, $used);
            $rest = substr($rest, $used);
        }
        if (($flags & 0x80) !== 0) {
            Cbor::only($rest);
        } elseif ($rest !== '') {
            throw new Refused('There is extra data in the answer.');
        }

        return new self(substr($bytes, 0, 32), ($flags & 1) !== 0, ($flags & 4) !== 0, (int) hexdec(bin2hex(substr($bytes, 33, 4))), $id, $key);
    }
}

/** The two checks: making a passkey and signing in with one. */
final class Passkeys
{
    /** @param string $origin such as https://site.example, @param string $site such as site.example */
    public function __construct(private readonly string $origin, private readonly string $site)
    {
    }

    public static function challenge(): string
    {
        return random_bytes(32);
    }

    /**
     * Section 7.1. Returns the passkey to store.
     *
     * @param array<mixed> $answer
     * @return array{id: string, key: string, counter: int}
     */
    public function register(array $answer, string $challenge): array
    {
        $this->client(fromBase64Url($answer['clientDataJSON'] ?? null), 'webauthn.create', $challenge);
        $object = Cbor::only(fromBase64Url($answer['attestationObject'] ?? null));
        // The attestation statement names the maker of the device. A public site has no reason to ask, so it is not used.
        if (!is_array($object) || !is_string($object['authData'] ?? null)) {
            throw new Refused('The new passkey is damaged.');
        }
        $data = $this->authenticator($object['authData']);
        if ($data->id === null || $data->key === null) {
            throw new Refused('The answer has no new passkey in it.');
        }

        return ['id' => $data->id, 'key' => PublicKey::toPem($data->key), 'counter' => $data->counter];
    }

    /**
     * Section 7.2. Returns the new counter to store.
     *
     * @param array<mixed> $answer
     */
    public function login(array $answer, string $challenge, string $pem, int $counter): int
    {
        $client = fromBase64Url($answer['clientDataJSON'] ?? null);
        $this->client($client, 'webauthn.get', $challenge);
        $raw = fromBase64Url($answer['authenticatorData'] ?? null);
        $data = $this->authenticator($raw);
        if (openssl_verify($raw . hash('sha256', $client, true), fromBase64Url($answer['signature'] ?? null), $pem, OPENSSL_ALGO_SHA256) !== 1) {
            throw new Refused('The signature is wrong.');
        }
        // A counter that does not grow means that two copies of the passkey exist. Many passkeys always send zero.
        if (($data->counter !== 0 || $counter !== 0) && $data->counter <= $counter) {
            throw new Refused('This passkey may have been copied, so it was not accepted.');
        }

        return $data->counter;
    }

    /** What the browser saw. This is where phishing fails, because the browser writes the real origin. */
    private function client(string $json, string $type, string $challenge): void
    {
        $data = json_decode($json, true);
        if (!is_array($data) || ($data['type'] ?? null) !== $type) {
            throw new Refused('This answer is for something else.');
        }
        if ($challenge === '' || !hash_equals($challenge, fromBase64Url($data['challenge'] ?? null))) {
            throw new Refused('This answer is old or was used before.');
        }
        if (($data['origin'] ?? null) !== $this->origin || ($data['crossOrigin'] ?? false) !== false) {
            throw new Refused('This answer was made for another website.');
        }
    }

    private function authenticator(string $bytes): AuthenticatorData
    {
        $data = AuthenticatorData::read($bytes);
        if (!hash_equals(hash('sha256', $this->site, true), $data->siteHash)) {
            throw new Refused('This passkey belongs to another website.');
        }
        if (!$data->present || !$data->verified) {
            throw new Refused('The passkey did not check that it was you.');
        }

        return $data;
    }
}

/** People and their passkeys, in SQLite. */
final class Accounts
{
    public function __construct(private readonly PDO $db)
    {
        $db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $db->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
        $db->exec('PRAGMA foreign_keys = ON');
        $db->exec('CREATE TABLE IF NOT EXISTS people (id TEXT PRIMARY KEY, name TEXT NOT NULL)');
        $db->exec('CREATE TABLE IF NOT EXISTS passkeys (id TEXT PRIMARY KEY, person TEXT NOT NULL REFERENCES people(id) ON DELETE CASCADE,
            public_key TEXT NOT NULL, counter INTEGER NOT NULL, made TEXT NOT NULL, used TEXT)');
    }

    /** @param array{id: string, key: string, counter: int} $passkey */
    public function add(string $person, string $name, array $passkey): void
    {
        $this->db->beginTransaction();
        try {
            $this->db->prepare('INSERT OR IGNORE INTO people (id, name) VALUES (?, ?)')->execute([$person, $name]);
            $this->db->prepare('INSERT INTO passkeys (id, person, public_key, counter, made) VALUES (?, ?, ?, ?, ?)')
                ->execute([toBase64Url($passkey['id']), $person, $passkey['key'], $passkey['counter'], gmdate('c')]);
            $this->db->commit();
        } catch (\PDOException) {
            $this->db->rollBack();
            throw new Refused('This passkey is already in use.');
        }
    }

    /** @return array<string, mixed>|null */
    public function passkey(string $id): ?array
    {
        return $this->row('SELECT passkeys.*, people.name FROM passkeys JOIN people ON people.id = person WHERE passkeys.id = ?', $id);
    }

    /** Saves the counter only if nobody else changed it first. */
    public function used(string $id, int $before, int $counter): void
    {
        $change = $this->db->prepare('UPDATE passkeys SET counter = ?, used = ? WHERE id = ? AND counter = ?');
        $change->execute([$counter, gmdate('c'), $id, $before]);
        if ($change->rowCount() !== 1) {
            throw new Refused('Please try again.');
        }
    }

    /** @return array<string, mixed>|null */
    public function person(string $id): ?array
    {
        return $this->row('SELECT id, name, (SELECT count(*) FROM passkeys WHERE person = people.id) AS passkeys FROM people WHERE id = ?', $id);
    }

    /** @return array<string, mixed>|null */
    private function row(string $sql, string $value): ?array
    {
        $query = $this->db->prepare($sql);
        $query->execute([$value]);
        $found = $query->fetch();
        if (!is_array($found)) {
            return null;
        }
        $row = [];
        foreach ($found as $column => $cell) {
            $row[(string) $column] = $cell;
        }

        return $row;
    }
}
