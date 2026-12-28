# Dwar द्वार

[![tests](https://github.com/anuzyadav/dwar/actions/workflows/tests.yml/badge.svg)](https://github.com/anuzyadav/dwar/actions/workflows/tests.yml)

A door without a password. Dwar signs people in with passkeys, using plain PHP and no packages.

![A carved wooden door next to a sign-in form](preview.jpg)

```
php -S localhost:8000 -t public public/index.php
```

Open http://localhost:8000 and make a passkey with your fingerprint, face or PIN. It needs PHP 8.2 or newer with OpenSSL and SQLite.

## Why passkeys

A password can be guessed, reused, stolen from a server or typed into a fake website. A passkey is a private key that stays on your device. The site stores only the public half, so there is nothing useful to steal. The browser signs the real address of the website into every answer, so a fake site gets an answer that is useless anywhere else.

## How it works

[`dwar.php`](dwar.php) follows the WebAuthn standard step by step:

- a CBOR reader for the data that authenticators send, with limits on size and depth
- public keys turned from COSE into DER by hand, for ES256 and RS256
- checks of the challenge, the origin, the site, the presence of the person and the signature
- a counter that shows when a passkey was copied

[`public/index.php`](public/index.php) is the demo site. Each challenge works once and for five minutes. Session ids change at every sign-in. Requests from other origins are refused. Nobody can ask the site who has an account, because a name is never looked up.

## How it is tested

The tests build a small authenticator in PHP and use it to forge every kind of wrong answer: a fake website, an old challenge, another key, a changed byte, a copied passkey, and a public key that is not on the curve. `dwar.php` passes PHPStan at its strictest level.

## On a real server

Set `DWAR_ORIGIN` to your address, such as `https://site.example`, and `DWAR_DB` to a file outside the web folder. Serve only the `public` folder. Add a limit on requests and a way back in for people who lose their device. The code has not been reviewed by an independent expert.

```
php test.php
```

Fonts: Rozha One and Hind by Indian Type Foundry, SIL Open Font License 1.1.

Developed by [Anuz Yadav](https://www.instagram.com/anuzz_yadu/). MIT licence.
