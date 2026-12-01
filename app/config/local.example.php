<?php
// Copy to local.php and set values for your XAMPP / production environment.
// Never commit local.php or paste real SMTP credentials into source control.
return [
    'app_env' => 'development',
    'app_url' => 'http://localhost/KeyNest',
    'db_host' => '127.0.0.1',
    'db_port' => '3306',
    'db_name' => 'keynest',
    'db_user' => 'root',
    'db_password' => '',

    // Optional: set a 64-hex secret or leave empty to auto-generate storage/.app_secret
    'app_secret' => getenv('KEYNEST_APP_SECRET') ?: '',

    // SMTP settings. Use port 587 + STARTTLS or port 465 + SMTPS.
    'mail_transport' => 'smtp',
    'mail_from' => getenv('KEYNEST_MAIL_FROM') ?: 'no-reply@example.com',
    'mail_from_name' => 'KeyNest Security',
    'smtp_host' => getenv('KEYNEST_SMTP_HOST') ?: 'smtp.example.com',
    'smtp_port' => (int)(getenv('KEYNEST_SMTP_PORT') ?: 587),
    'smtp_security' => getenv('KEYNEST_SMTP_SECURITY') ?: 'starttls',
    'smtp_auth' => true,
    'smtp_auth_method' => 'LOGIN',
    'smtp_username' => getenv('KEYNEST_SMTP_USERNAME') ?: 'no-reply@example.com',
    'smtp_password' => getenv('KEYNEST_SMTP_PASSWORD') ?: '',
    'smtp_timeout' => 15,

    // In local development, return OTP/links in the UI when SMTP credentials are not configured.
    'dev_show_tokens' => true,
];
