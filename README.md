# Encryption

Secrets kept encrypted at rest — API keys in options, transients and meta, and
any column of your own — keyed from the site's own salts, for a WordPress plugin.

## What it does

A plugin that talks to Stripe, Cloudflare or a fraud service stores an API key,
and `wp_options` is the obvious place for it. That puts the key in every database
dump and every backup on somebody's laptop. This keeps it there as ciphertext
instead, with the key in `wp-config.php`, which travels far less freely.

It is the family's one copy of encryption: other packages call it rather than
carry their own (`sugarcommerce/fields` encrypts its `encrypted` fields here).
Nothing has to be configured — the key comes from the salts every install has —
and a site that wants the key out of its salts defines `WP_ENCRYPTION_KEY`.

## Features

* Keep an API key encrypted in the database, overridable from `wp-config.php` or the environment
* Tell a settings screen where a value came from: a constant, the environment or the database
* Encrypt transients and user and post meta the same way
* Read a saved secret through WordPress's own `get_option()`, decrypted
* Encrypt a column of your own with an authenticated cipher (AES-256-GCM): a value altered in the database fails to decrypt instead of decrypting to something else
* Give each purpose its own key, so one plugin's values never open under another's
* Move values to a new key with a re-encrypt that is safe to run twice
* Still read values written in the older formats, and say which they are so a migration can move them

## Installation

```bash
composer require sugarcommerce/encryption
```

## Quick start

```php
use SugarCommerce\Encryption\Secrets;

$secrets = new Secrets( 'myplugin' );

$secrets->update_option( 'stripe_secret_key', $key ); // ciphertext in wp_options
$key = $secrets->get_option( 'stripe_secret_key' );   // the key
```

A constant `MYPLUGIN_STRIPE_SECRET_KEY` in `wp-config.php` wins, then an
environment variable of that name, then the encrypted option — and while either
supplies it, saving is refused. `get_setting_description()` and
`get_option_info()` tell a settings screen which. `set_transient()`,
`update_user_meta()` and `update_post_meta()` work the same way.

## The cipher on its own

`Cipher` is the cipher for a column of your own.
`$new->reencrypt( $stored, $old )` moves a value to a new key and is safe to
run twice.

Each purpose has its own key: the one a value is written under is derived from
the site's (or yours) with HKDF-SHA256 and a purpose label — the prefix, or the
third argument — so a value one plugin encrypted does not open under another
plugin's `Cipher`, though both start from the same salts:

```php
use SugarCommerce\Encryption\Cipher;

$keys  = new Cipher( 'myplugin', null, 'myplugin/api-keys' );
$hooks = new Cipher( 'myplugin', null, 'myplugin/webhooks' ); // cannot read $keys' values
```

Values are written as `__PREFIX_ENCRYPTED__v3:`. The `v2:` values written
before, under the key every purpose shared, still decrypt; `is_legacy_format()`
says so and saving them again moves them. A key of your own must be at least 32
bytes (`Cipher::MIN_KEY_BYTES`) — a shorter one throws rather than being
stretched into a guessable key; pass an old short key to `also_open()` to read
what it wrote.

Code whose stored values already carry a marker of its own keeps the marker and
uses the unmarked payload, the same AES-256-GCM nonce, tag and ciphertext that
follows the marker:

```php
$cipher = ( new Cipher( 'myplugin', null, 'myplugin/columns' ) )->also_open( $material_of_the_old_key );

$stored = 'mine:' . $cipher->seal( $value );           // under the purpose's key
$value  = $cipher->open( substr( $stored, 5 ) );        // or a WP_Error
```

A payload carries no version, so without a named purpose `seal()` stays on the
shared site key that payloads sealed before purposes are under; name one for new
code. `open()` with a purpose tries the purpose's key, then the shared one.
`also_open()` takes the key material an older copy hashed into its key, so its
values still read; nothing is written under it.

## Where the key comes from

In order (`Key::resolve()`): a key passed to the `Cipher`, then
`WP_ENCRYPTION_KEY`, then the four `*_KEY` constants of `wp-config.php`. Those
are used only when they are secret. A site still on the "put your unique phrase
here" placeholders, with an empty one, or with one value pasted into two keys or
salts would get a key anyone can work out, so it uses `wp_salt( 'auth' )` and
`wp_salt( 'secure_auth' )` instead: core swaps such values for a random secret it
keeps in the database. A site with real keys keeps the key it has always had.
Values a placeholder site encrypted before still decrypt (under the old, public
key, `Key::previous()`), and `$cipher->reencrypt( $stored )` or saving them again
moves them to the new one.

## Security

* **A leaked database dump or backup** — values are AES-256-GCM ciphertext under a key that is not in the database; each purpose has its own key.
* **A value altered in the database** — GCM authenticates, so it fails to decrypt (a `WP_Error`) rather than decrypting to plaintext of the attacker's choosing.
* **A guessable key** — a key of your own under 32 bytes throws; placeholder salts are never used as key material.
* **Secrets in logs and bug reports** — `var_dump()` and `print_r()` show `[redacted]`, and every secret argument is a `#[\SensitiveParameter]`.

This protects a leaked dump or backup, not a server whose files are taken: the
key comes from `wp-config.php` (or `WP_ENCRYPTION_KEY`).

## Layout

`Cipher` the cipher, `Secrets` a plugin's secret store, `Key` where the key
comes from, and `Traits/Secrets/` the jobs `Secrets` is split into: constants and
environment variables (`Configured`), transients and meta (`Stored`) and
`get_option()` (`Interception`).

## Requirements

* PHP 8.3 or later
* WordPress 7.2 or later
* The OpenSSL extension

## License

GPL-2.0-or-later
