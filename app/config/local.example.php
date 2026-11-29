<?php
// Copy to local.php and set values for your XAMPP environment.
return [
    'app_env' => 'development',
    'app_url' => 'http://localhost/KeyNest',
    'db_host' => '127.0.0.1',
    'db_port' => '3306',
    'db_name' => 'keynest',
    'db_user' => 'root',
    'db_password' => '',
    // SMTP settings. Use port 587 + STARTTLS or port 465 + SMTPS.
    'mail_transport' => 'smtp',
    'mail_from' => 'no-reply@example.com',
    'mail_from_name' => 'KeyNest',
    'smtp_host' => 'smtp.example.com',
    'smtp_port' => 587,
    'smtp_security' => 'starttls',
    'smtp_auth' => true,
    'smtp_auth_method' => 'LOGIN',
    'smtp_username' => 'no-reply@example.com',
    'smtp_password' => 'replace-with-provider-app-password',
    'smtp_timeout' => 15,
    // In local development, return one-time links in the UI instead of sending email.
    'dev_show_tokens' => true,
];
