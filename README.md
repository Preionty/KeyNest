<p align="center">
  <img src="public/assets/images/keynest-mark.png" width="150" alt="KeyNest logo">
</p>

<h1 align="center">KeyNest</h1>

<p align="center">A modern, zero-knowledge Password Manager SaaS platform built with PHP 8, MySQL/MariaDB, HTML5, CSS3, JavaScript, and Web Crypto.</p>

<p align="center"><strong>PHP 8.2+ · MariaDB/MySQL · PHPMailer · AES-256-GCM · Argon2id · TOTP 2FA · Biometric Liveness</strong></p>

## Key Capabilities

- **Zero-Knowledge Encryption**: Master Password derives an encryption key in the browser using **Argon2id** (`t=3, m=64 MiB, p=1`), unwrapping a random 256-bit Data Encryption Key (DEK). All passwords, notes, folders, and password history are encrypted client-side with **AES-256-GCM** before leaving the browser.
- **Email Verification & Account Auth**: 6-digit OTP registration verification and password reset via **PHPMailer** SMTP, email change OTP verification, Argon2id/bcrypt account password hashing, CSRF protection, and rate limiting.
- **Multi-Factor & Biometric Security**: RFC 6238 **TOTP 2FA** with offline SVG QR code + single-use backup codes, plus optional **WebRTC Face Authentication** with active liveness detection, encrypted descriptor templates, explicit user consent, and password fallback.
- **Modern Dashboard & Vault**: KPI overview, security score, weak/reused/compromised warnings, recently added & accessed accounts, categories & folders, favorites, password history, customizable generator, `.keynest` encrypted backups, and CSV import/export.
- **Intelligent Security Analyzer**: Entropy scoring, sequence/keyboard-walk detection, reuse grouping, local breach list, and optional privacy-preserving **HIBP k-Anonymity** (5-char SHA-1 prefix only).
- **Governance & Recovery**: Trusted devices, active session revocation, security alerts, emergency contact access with waiting period, configurable inactivity auto-lock, light/dark themes, and a zero-knowledge **Admin Console**.

## Project Structure

```text
KeyNest/
├── app/
│   ├── bootstrap.php                   Sessions, PDO, security headers, OTP/rate-limit/logging helpers
│   ├── config/
│   │   ├── config.php                  .env loader, env-var mapping, and local.php merge
│   │   ├── local.example.php           Local config override template
│   │   └── local.php                   Private local overrides (gitignored)
│   └── services/
│       ├── Biometrics.php              User-bound AES-256-GCM template/secret encryption & cosine matching
│       ├── Mailer.php                  PHPMailer SMTP delivery + HTML/text OTP & security alert templates
│       └── Totp.php                    RFC 6238 TOTP generator/verifier & backup codes
├── database/
│   └── migrations/
│       ├── 001_initial.sql             Base schema (users, vault_settings, vault_items, sessions, events)
│       └── 002_saas_upgrade.sql        SaaS upgrade (OTPs, 2FA backups, face templates, trusted devices, emergency, notifications)
├── public/
│   ├── api.php                         JSON API endpoints
│   ├── index.php                       SaaS application shell & modals
│   ├── verify.html / reset.html        Standalone OTP/link verification & reset pages
│   └── assets/
│       ├── css/                        App, auth, and SaaS design system stylesheets
│       ├── images/                     KeyNest logo
│       ├── js/                         crypto.js, qr.js, analyzer.js, face-auth.js, app.js, theme.js
│       └── vendor/                     Pinned jQuery 3.7.1 & argon2-browser 1.18.0 WASM
├── storage/                            App secret & keynest_error.log (blocked via .htaccess)
├── vendor/                             PHPMailer & PSR-4 autoloader
├── .env.example                        Environment configuration template
├── composer.json                       Composer dependencies (phpmailer/phpmailer)
└── .htaccess                           Rewrites and blocks private folders
```

## Setup on Windows (XAMPP)

### 1. Start Apache and MySQL
Open **XAMPP Control Panel** and start **Apache** and **MySQL**.

### 2. Run Database Migrations
Open `http://localhost/phpmyadmin` and import in order:
1. `database/migrations/001_initial.sql` (only if creating the `keynest` database for the first time)
2. `database/migrations/002_saas_upgrade.sql` (idempotent upgrade for existing `keynest` databases)

### 3. Configure `.env` for Real SMTP OTP Emails
Copy `.env.example` to `.env` in `C:\xampp\htdocs\KeyNest\.env`, then replace every sample credential and sender address with values from a mail provider you control. The checked-in example uses Resend SMTP. Its test sender is restricted to the Resend account owner; to send to arbitrary users, verify a domain in Resend and use a sender address on that domain.

For a Gmail sender account, use these SMTP values instead:

```ini
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_ENCRYPTION=tls
SMTP_USERNAME=your-email@gmail.com
SMTP_PASSWORD=your-16-char-app-password
SMTP_FROM_EMAIL=your-email@gmail.com
SMTP_FROM_NAME=KeyNest Security
```

- **Gmail note**: Use a Gmail account you control for both `SMTP_USERNAME` and `SMTP_FROM_EMAIL`. Enable 2-Step Verification and generate a Google App Password for `SMTP_PASSWORD`; do not use the account's normal password.
- The address entered by a KeyNest user is only the recipient. Users do not need to provide their own SMTP credentials.
- SMTP email delivery is mandatory for registration, email change, and password reset. OTP codes are never displayed in the UI.
- A successful SMTP response means the provider accepted the message for delivery; it does not prove the message reached the inbox. Check the recipient inbox, spam folder, and provider delivery logs.
- Start **MySQL** in the XAMPP Control Panel before using the app (or install it as a Windows service so it starts automatically with Windows).

### 4. Open KeyNest
Visit **`http://localhost/KeyNest/`**.

- `http://localhost` is treated as a secure context by Chrome, Edge, and Firefox for Web Crypto, Clipboard, and Camera (Face Authentication).
- To promote an account to Admin for testing the Admin Console:
  ```sql
  UPDATE users SET role = 'admin' WHERE email_normalized = 'your-email@example.com';
  ```
- Diagnostic PHP, PDO, and PHPMailer errors are logged to `storage/keynest_error.log`.
