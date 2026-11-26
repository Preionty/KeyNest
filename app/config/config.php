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
    'dev_show_tokens' => getenv('KEYNEST_DEV_SHOW_TOKENS') === '1',
];
$localFile = __DIR__ . '/local.php';
return is_file($localFile) ? array_merge($defaults, require $localFile) : $defaults;
