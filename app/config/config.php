<?php
declare(strict_types=1);

$defaults = [
    'app_env' => getenv('KEYNEST_ENV') ?: 'development',
    'app_url' => rtrim(getenv('KEYNEST_URL') ?: 'http://localhost/KeyNest', '/'),
    'db_host' => getenv('KEYNEST_DB_HOST') ?: '127.0.0.1',
    'db_port' => getenv('KEYNEST_DB_PORT') ?: '3306',
    'db_name' => getenv('KEYNEST_DB_NAME') ?: 'keynest',
    'db_user' => getenv('KEYNEST_DB_USER') ?: 'root',
    'db_password' => getenv('KEYNEST_DB_PASSWORD') ?: '',
    'session_name' => 'KEYNESTSESSID',
    'session_idle_seconds' => 1800,
    'session_absolute_seconds' => 43200,
    'mail_from' => getenv('KEYNEST_MAIL_FROM') ?: 'no-reply@localhost',
    'mail_from_name' => getenv('KEYNEST_MAIL_FROM_NAME') ?: 'KeyNest',
    'mail_transport' => getenv('KEYNEST_MAIL_TRANSPORT') ?: 'smtp',
    'smtp_host' => getenv('KEYNEST_SMTP_HOST') ?: '',
    'smtp_port' => (int)(getenv('KEYNEST_SMTP_PORT') ?: 587),
    'smtp_security' => getenv('KEYNEST_SMTP_SECURITY') ?: 'starttls',
    'smtp_auth' => getenv('KEYNEST_SMTP_AUTH') !== '0',
    'smtp_auth_method' => getenv('KEYNEST_SMTP_AUTH_METHOD') ?: 'LOGIN',
    'smtp_username' => getenv('KEYNEST_SMTP_USERNAME') ?: '',
    'smtp_password' => getenv('KEYNEST_SMTP_PASSWORD') ?: '',
    'smtp_timeout' => (int)(getenv('KEYNEST_SMTP_TIMEOUT') ?: 15),
    'dev_show_tokens' => getenv('KEYNEST_DEV_SHOW_TOKENS') === '1',
];
$localFile = __DIR__ . '/local.php';
return is_file($localFile) ? array_merge($defaults, require $localFile) : $defaults;
