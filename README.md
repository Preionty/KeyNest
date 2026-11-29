<p align="center">
  <img src="public/assets/images/keynest-mark.png" width="150" alt="KeyNest logo">
</p>

<h1 align="center">KeyNest</h1>

<p align="center">A browser-encrypted password vault built for a Web Programming course project.</p>

<p align="center"><strong>Beta · PHP 8+ · MySQL · HTML · CSS · JavaScript · jQuery</strong></p>

> **Course/demo project:** KeyNest is for learning and local demonstrations. It has not had an independent security audit. Use dummy accounts and sample passwords while learning; do not expose this Beta to the public internet or trust it with important credentials.

## Contents

- [What is KeyNest?](#what-is-keynest)
- [Features](#features)
- [How the security design works](#how-the-security-design-works)
- [Requirements](#requirements)
- [Run with XAMPP on Windows](#run-with-xampp-on-windows)
- [Create an account and unlock the vault](#create-an-account-and-unlock-the-vault)
- [Optional: configure email delivery](#optional-configure-email-delivery)
- [Project structure](#project-structure)
- [Common problems](#common-problems)
- [Security limits](#security-limits)

## What is KeyNest?

KeyNest is a small full-stack password manager application. It lets a user save website logins and private notes in an encrypted vault. The user interface and encryption run in the browser; PHP provides the API, and MySQL stores account information and encrypted vault records.

The project is designed to help demonstrate how a browser interface, AJAX requests, PHP endpoints, database tables, and client-side cryptography can work together. It is a Beta course project, not a finished commercial password manager.

## Features

- Create an account, verify an email address, sign in, sign out, and reset the **account password**.
- Set a separate **Master Password** to create and unlock the vault.
- Save website logins and secure notes. Vault records are encrypted in the browser before they are sent to PHP.
- Search and filter vault items locally; mark logins as favorites.
- Generate passwords in the browser and copy them to the clipboard. KeyNest attempts to clear a copied password after 30 seconds when the browser allows it.
- Check basic password strength and reuse locally after unlocking the vault.
- Save recovery details inside encrypted login records.
- Create an encrypted backup and restore it to the same account and vault.
- View active sessions, sign out other sessions, and review security activity.
- Use light or dark theme, responsive layouts, and an inactivity lock for the unlocked vault.
- View account and system metadata in the admin page. Admins cannot view decrypted vault contents.

## How the security design works

There are three different secrets to understand:

| Secret | What it does | Can it unlock the vault? |
| --- | --- | --- |
| **Account password** | Signs in to the KeyNest account. | No |
| **Master Password** | Unlocks the vault in the browser. | Yes |
| **Recovery key** | A separate backup method for unlocking the vault. Save it somewhere safe and private. | Yes |

Changing or resetting the Account password does **not** reset the Master Password and cannot recover the vault. If both the Master Password and recovery key are lost, the encrypted vault cannot be recovered.

When a vault item is saved, the browser encrypts its contents and sends the encrypted record to the PHP API. The database stores that encrypted record. The server does not receive the Master Password or the recovery key, and it does not decrypt vault items.

In simplified form:

```text
Master Password ──> Argon2id key derivation ──> unlocks a wrapped random vault key
                                                        │
Vault item ──> AES-256-GCM encryption in browser ──────┴──> ciphertext sent to PHP/MySQL
```

This design protects vault contents at the database level, but it cannot protect a user from a compromised computer, malicious browser extension, malicious script, or unsafe public deployment.

## Requirements

- Windows with [XAMPP](https://www.apachefriends.org/) installed.
- Apache, MySQL/MariaDB, and PHP 8 or later in XAMPP.
- PHP extensions `pdo_mysql` and `mbstring` enabled.
- Apache `mod_rewrite` enabled and `AllowOverride All` permitted for the project directory.
- A current browser such as Chrome, Edge, or Firefox. Clipboard and Web Crypto features need a secure browser context; `http://localhost` is treated as secure by modern browsers.

The browser libraries are included locally, so Composer or a Node.js build is not required to run the app.

## Run with XAMPP on Windows

### 1. Put the project in `htdocs`

The expected folder is:

```text
C:\xampp\htdocs\KeyNest
```

If you are cloning it for the first time, open PowerShell and run:

```powershell
cd C:\xampp\htdocs
git clone https://github.com/Preionty/KeyNest.git
```

If the folder already exists, do not clone over it. Open that folder and continue with the setup below.

### 2. Start Apache and MySQL

1. Open **XAMPP Control Panel**.
2. Click **Start** next to **Apache**.
3. Click **Start** next to **MySQL**.

Both services should show as running. Apache serves the website; MySQL stores accounts and encrypted records.

### 3. Create the database

1. Open [http://localhost/phpmyadmin](http://localhost/phpmyadmin).
2. Select the **Import** tab.
3. Choose `C:\xampp\htdocs\KeyNest\database\migrations\001_initial.sql`.
4. Click **Import** or **Go**.

The SQL migration creates the `keynest` database and its tables. You normally only need to import it once. Do not re-import it if you already have data you want to keep.

### 4. Create your local configuration

In PowerShell:

```powershell
cd C:\xampp\htdocs\KeyNest
Copy-Item app\config\local.example.php app\config\local.php
```

Only run the copy command if `app\config\local.php` does not already exist. If it exists, keep it and edit its current values instead of overwriting it.

Open `app\config\local.php` in a text editor. The example defaults match a typical local XAMPP setup:

- Database name: `keynest`
- Database user: `root`
- Database password: blank
- App URL: `http://localhost/KeyNest`
- `dev_show_tokens`: `true`

If you changed your MySQL username or password, update `db_user` and `db_password`. The real `local.php` file is excluded from Git because it may contain private settings.

### 5. Open KeyNest

Visit:

**[http://localhost/KeyNest/](http://localhost/KeyNest/)**

The root `.htaccess` sends the request into `public/`. You should not need to open `public/index.php` directly.

### 6. Create an account and vault

1. Choose **Create account** and enter your name, email, and an Account password of 12–72 bytes.
2. With the default local setting `dev_show_tokens=true`, KeyNest displays a development email-verification link in the page. Open that link to verify the account; SMTP is not required for local practice.
3. Sign in with your email and **Account password**.
4. When prompted, create a separate **Master Password** for the vault. It must be at least 12 characters.
5. Save the generated recovery key somewhere private and offline. Do not put it in the vault it is meant to recover.

After account sign-in, the vault still needs its Master Password. This is expected: account sign-in and vault unlock are separate steps.

## Optional: configure email delivery

SMTP is only needed if you want verification, account-reset, and new-device notification messages delivered to a real mailbox. For local course demonstrations, leave `dev_show_tokens` set to `true`; KeyNest will show the verification/reset link in the local page instead.

To enable real email delivery, edit `app/config/local.php` with SMTP settings from your email provider:

| Setting | Meaning |
| --- | --- |
| `mail_transport` | Use `smtp`. |
| `mail_from` / `mail_from_name` | Sender email address and display name. |
| `smtp_host` | Provider's SMTP server name. |
| `smtp_port` | Commonly `587` with STARTTLS or `465` with SMTPS. |
| `smtp_security` | `starttls` or `smtps`, as required by your provider. |
| `smtp_auth` | Usually `true` for authenticated provider mail. |
| `smtp_username` | SMTP account username, often the full email address. |
| `smtp_password` | Provider-issued SMTP credential or app password. Do not use or share your normal password if the provider requires an app password. |
| `dev_show_tokens` | Set to `false` only after SMTP is configured and ready. |

Never commit `app/config/local.php` or paste SMTP credentials into GitHub, screenshots, or chat. Some school/work email providers restrict SMTP or app passwords; ask the provider administrator if authentication is unavailable.

## Project structure

```text
KeyNest/
├── app/
│   ├── bootstrap.php             PHP sessions, database access, and shared helpers
│   └── config/
│       ├── config.php            Default settings and environment variables
│       ├── local.example.php     Safe local setup template
│       └── local.php             Your private local settings (not committed)
├── database/
│   └── migrations/001_initial.sql  Database and table definitions
├── public/
│   ├── api.php                   PHP JSON API endpoints
│   ├── index.php                 Main app and account UI
│   ├── verify.html               Email verification page
│   ├── reset.html                Account password reset page
│   └── assets/
│       ├── css/                  App styles and themes
│       ├── images/               KeyNest logo used by the website
│       ├── js/                   UI logic and browser-side encryption
│       └── vendor/               Pinned jQuery and Argon2 browser library
├── storage/                     Reserved for private local files
├── .htaccess                    Routes requests and blocks private folders
└── README.md
```

## Common problems

### The page does not open

- Confirm Apache is running in XAMPP.
- Use `http://localhost/KeyNest/` (or include the port if Apache uses a custom port, for example `http://localhost:8080/KeyNest/`).
- If Apache reports a rewrite error, check that `mod_rewrite` is enabled and the `htdocs` directory allows `.htaccess` overrides.

### “Could not connect to database” or a server error appears

- Confirm MySQL is running in XAMPP.
- Confirm the `keynest` database exists in phpMyAdmin.
- Check `db_host`, `db_port`, `db_name`, `db_user`, and `db_password` in `app/config/local.php`.
- For more detail, check XAMPP's Apache/PHP error log at `C:\xampp\apache\logs\error.log`. Do not post logs publicly if they contain private information.

### Sign-in says the password is incorrect or the account is not verified

- Use the **Account password** created during registration, not your Master Password or email inbox password.
- Verify the account using the development link shown after registration, or use **Resend verification link**.
- Use the same email address that you registered with.

### I signed in, but the vault is still locked

Account sign-in does not unlock the vault. Enter the vault's **Master Password**, or choose the recovery-key option and use the recovery key saved during vault setup.

### SMTP email does not arrive

- For local practice, keep `dev_show_tokens=true` and use the link shown by KeyNest.
- For real email, check the SMTP host, port, TLS mode, sender, username, and app password in the private `local.php` file.
- Check the mailbox's Spam/Junk folder and the XAMPP Apache/PHP error log.

## Security limits

- This is a Beta learning project and has not received an independent security audit. Keep it on localhost and use demo data.
- A production deployment would need HTTPS, careful server configuration, operational monitoring, backups, security review, and additional abuse protections.
- A compromised computer, malicious browser extension, injected script/XSS, or unsafe deployment may expose data while the vault is unlocked.
- Password health checks are basic local heuristics; they are not a guarantee that a password is safe.
- There is no browser autofill extension or mobile app.
- KeyNest has no subscriptions, paid tiers, billing, or payment processing.

## Browser libraries

Third-party browser libraries are pinned and stored locally:

- jQuery 3.7.1 — `public/assets/vendor/jquery-3.7.1.min.js`
- argon2-browser 1.18.0 — `public/assets/vendor/argon2-browser-1.18.0.min.js`

Their license files are next to the libraries. The current Argon2id settings use 3 iterations, 64 MiB of memory, and one lane. Key derivation may take longer on older devices. Browser JavaScript cannot guarantee secure erasure of secrets from memory.
