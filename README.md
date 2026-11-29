# KeyNest Beta

KeyNest is a full-stack PHP/MySQL password vault for local XAMPP development. The browser encrypts every vault item before sending it to PHP. This is a Beta project; do not use it to store real credentials or expose it to the public internet.

## Included features

- Registration, email verification, login, logout, and account password reset.
- Separate Master Password vault unlock and a one-time recovery key.
- Client-side Argon2id key derivation, AES-256-GCM encryption, and encrypted item storage.
- Login records, categories, favorites, password reveal/copy, secure notes, and local search.
- Local password generation and basic local password health checks.
- Recovery URLs, recovery contact details, codes, and instructions stored inside encrypted items.
- Encrypted backup download and restore for the same account/vault.
- Session listing/revocation, security events, and a metadata-only admin view.
- Responsive HTML/CSS/JavaScript interface, jQuery AJAX, PHP 8+, and MySQL.

## XAMPP setup

1. Install XAMPP with Apache, MySQL/MariaDB, and PHP 8 or later. Enable PHP `pdo_mysql` and `mbstring` extensions.
2. Copy this folder to `C:/xampp/htdocs/KeyNest`. The project-root `.htaccess` routes requests to `public/` and denies web access to private source, database, and storage folders. Make sure Apache has `mod_rewrite` enabled and `AllowOverride All` enabled for `htdocs`.
3. Open `http://localhost/KeyNest/`. For production, configure an HTTPS virtual host whose `DocumentRoot` is this project's `public` directory and keep the project folder outside `htdocs`.

   ```apache
   <VirtualHost *:80>
       ServerName keynest.local
       DocumentRoot "C:/path/to/keynest/public"
       <Directory "C:/path/to/keynest/public">
           AllowOverride All
           Require all granted
       </Directory>
   </VirtualHost>
   ```

   The virtual host snippet above is an optional production-style layout. Browser clipboard and Web Crypto features require a secure context, which modern browsers treat as secure on localhost.
4. Start MySQL in the XAMPP Control Panel. Import `database/migrations/001_initial.sql` using phpMyAdmin or the MySQL command line. The migration creates the `keynest` database and tables.
5. Copy `app/config/local.example.php` to `app/config/local.php`. Set database credentials and `app_url` if needed. For local development, keep `app_env=development` and `dev_show_tokens=true`; verification/reset links appear in the UI and are not emailed. To exercise email, set `dev_show_tokens` to `false` and configure SMTP below.
6. Register an account. Follow the email verification link. If local mail is not configured, use the development link displayed after registration.
7. To enable the admin page for a verified account, use phpMyAdmin locally and set that account's role: `UPDATE users SET role='admin' WHERE email_normalized='your-email@example.com';`. Sign out and back in to refresh the role.

## Configuration

`app/config/local.php` is excluded from version control. Environment variables can also be set for `KEYNEST_ENV`, `KEYNEST_URL`, `KEYNEST_DB_HOST`, `KEYNEST_DB_PORT`, `KEYNEST_DB_NAME`, `KEYNEST_DB_USER`, `KEYNEST_DB_PASSWORD`, `KEYNEST_MAIL_FROM`, `KEYNEST_MAIL_FROM_NAME`, `KEYNEST_MAIL_TRANSPORT`, `KEYNEST_SMTP_HOST`, `KEYNEST_SMTP_PORT`, `KEYNEST_SMTP_SECURITY`, `KEYNEST_SMTP_AUTH`, `KEYNEST_SMTP_AUTH_METHOD`, `KEYNEST_SMTP_USERNAME`, `KEYNEST_SMTP_PASSWORD`, and `KEYNEST_SMTP_TIMEOUT`.

## SMTP email

KeyNest sends verification, account-reset, and new-device notification email through the configured SMTP server. Set these values in `app/config/local.php`:

- `mail_transport`: `smtp` (or `php_mail` for a previously configured PHP mail relay).
- `mail_from` and `mail_from_name`: sender address and display name. The provider may require the sender address to match the authenticated account.
- `smtp_host`, `smtp_port`, and `smtp_security`: provider hostname, port, and `starttls` (commonly port 587) or `smtps` (commonly port 465).
- `smtp_auth`, `smtp_auth_method`, `smtp_username`, and `smtp_password`: SMTP authentication; `LOGIN` and `PLAIN` are supported. Use an app password or SMTP credential from your email provider, never your normal account password when the provider offers app passwords.
- `smtp_timeout`: connection/read timeout in seconds (3–30).

The SMTP client verifies TLS certificates and host names. Unencrypted `none` security is accepted only for a development SMTP service on localhost/loopback. Keep `app/config/local.php` private and never commit SMTP credentials. A failed verification email is reported after account creation so you can correct the settings and request another link.

## Browser dependencies

Third-party browser libraries are vendored locally and pinned:

- jQuery 3.7.1 — `public/assets/vendor/jquery-3.7.1.min.js`
- argon2-browser 1.18.0 — `public/assets/vendor/argon2-browser-1.18.0.min.js`

License files are stored next to each library. SHA-256 checksums:

```text
jquery-3.7.1.min.js          FC9A93DD241F6B045CBFF0481CF4E1901BECD0E12FB45166A8F17F95823F0B1A
argon2-browser-1.18.0.min.js 77C64B946BAF1A5116DC591F4B9965D636B1B455F75EDD2D4A587CB75E01687B
```

Argon2id parameters are currently fixed at 3 iterations, 64 MiB, and one lane. The application may feel slow on older phones while deriving a key. AES-GCM keys and plaintext are held in JavaScript memory only while the vault is unlocked; browsers cannot guarantee secure memory erasure.

## Project map

- `app/` — PHP bootstrap, configuration, database connection, and API support.
- `public/` — Apache document root, HTML pages, CSS, JavaScript, and JSON API endpoint.
- `database/migrations/` — initial MySQL schema.
- `storage/` — reserved for local files; not directly served by Apache.

## Beta security limits

This project has not undergone an independent security audit. Keep it on localhost with demo data. XSS, malicious browser extensions, compromised browser scripts, endpoint malware, and unsafe deployment can expose a vault after unlock. Account password reset does not recover vault data. If both the Master Password and recovery key are lost, the encrypted vault cannot be recovered. Account passwords are limited to 72 bytes for consistent hashing across PHP builds. KeyNest does not include subscriptions, payments, premium restrictions, browser autofill, or mobile apps.
