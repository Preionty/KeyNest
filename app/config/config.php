<?php
declare(strict_types=1);

$projectRoot = dirname(__DIR__, 2);
$envFile = $projectRoot . '/.env';
$fileEnv = [];

if (is_file($envFile)) {
    // On Windows, is_readable() can report false for an ACL-readable file.
    // Attempt the read directly and fall back safely if PHP cannot open it.
    $lines = @file($envFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    if (!is_array($lines)) {
        error_log('KeyNest configuration: project .env file could not be read.');
        $lines = [];
    }
    foreach ($lines as $line) {
        $trimmed = trim($line);
        if ($trimmed === '' || str_starts_with($trimmed, '#')) {
            continue;
        }
        $eqPos = strpos($trimmed, '=');
        if ($eqPos === false) {
            continue;
        }
        $key = trim(substr($trimmed, 0, $eqPos));
        $val = trim(substr($trimmed, $eqPos + 1));
        if (strlen($val) >= 2 && (($val[0] === '"' && $val[strlen($val) - 1] === '"') || ($val[0] === "'" && $val[strlen($val) - 1] === "'"))) {
            $val = substr($val, 1, -1);
        }
        if ($key !== '') {
            $fileEnv[$key] = $val;
        }
    }
}

$env = static function (array $keys, string $default = '') use ($fileEnv): string {
    foreach ($keys as $k) {
        $v = getenv($k);
        if ($v !== false && $v !== '') {
            return (string)$v;
        }
        if (isset($_ENV[$k]) && $_ENV[$k] !== '') {
            return (string)$_ENV[$k];
        }
        if (array_key_exists($k, $fileEnv) && $fileEnv[$k] !== '') {
            return (string)$fileEnv[$k];
        }
    }
    return $default;
};

$envBool = static function (array $keys, bool $default) use ($env): bool {
    $raw = strtolower(trim($env($keys, '')));
    if ($raw === '') {
        return $default;
    }
    return in_array($raw, ['1', 'true', 'yes', 'on'], true);
};

$appEnv = $env(['APP_ENV', 'KEYNEST_ENV'], 'development');
$smtpPassword = $env(['SMTP_PASSWORD', 'KEYNEST_SMTP_PASSWORD'], '');
$smtpUsername = $env(['SMTP_USERNAME', 'KEYNEST_SMTP_USERNAME'], '');
$mailFrom = $env(['SMTP_FROM_EMAIL', 'KEYNEST_MAIL_FROM'], $smtpUsername ?: 'no-reply@localhost');

$defaults = [
    'app_env' => $appEnv,
    'app_debug' => $envBool(['APP_DEBUG', 'KEYNEST_DEBUG'], $appEnv === 'development'),
    'app_url' => rtrim($env(['APP_URL', 'KEYNEST_URL'], 'http://localhost/KeyNest'), '/'),
    'app_secret' => $env(['APP_SECRET', 'KEYNEST_APP_SECRET'], ''),
    'db_host' => $env(['DB_HOST', 'KEYNEST_DB_HOST'], '127.0.0.1'),
    'db_port' => $env(['DB_PORT', 'KEYNEST_DB_PORT'], '3306'),
    'db_name' => $env(['DB_NAME', 'KEYNEST_DB_NAME'], 'keynest'),
    'db_user' => $env(['DB_USER', 'KEYNEST_DB_USER'], 'root'),
    'db_password' => $env(['DB_PASSWORD', 'KEYNEST_DB_PASSWORD'], ''),
    'session_name' => 'KEYNESTSESSID',
    'session_idle_seconds' => 1800,
    'session_absolute_seconds' => 43200,
    'trusted_device_days' => 30,
    'otp_ttl_minutes' => 5,
    'mail_from' => $mailFrom,
    'mail_from_name' => $env(['SMTP_FROM_NAME', 'KEYNEST_MAIL_FROM_NAME'], 'KeyNest Security'),
    'mail_transport' => $env(['MAIL_TRANSPORT', 'KEYNEST_MAIL_TRANSPORT'], 'smtp'),
    'smtp_host' => $env(['SMTP_HOST', 'KEYNEST_SMTP_HOST'], ''),
    'smtp_port' => (int)$env(['SMTP_PORT', 'KEYNEST_SMTP_PORT'], '587'),
    'smtp_security' => strtolower($env(['SMTP_ENCRYPTION', 'KEYNEST_SMTP_SECURITY'], 'tls')),
    'smtp_auth' => $envBool(['SMTP_AUTH', 'KEYNEST_SMTP_AUTH'], true),
    'smtp_auth_method' => $env(['KEYNEST_SMTP_AUTH_METHOD'], 'LOGIN'),
    'smtp_username' => $smtpUsername,
    'smtp_password' => $smtpPassword,
    'smtp_timeout' => (int)$env(['SMTP_TIMEOUT', 'KEYNEST_SMTP_TIMEOUT'], '15'),
];

$localFile = __DIR__ . '/local.php';
if (is_file($localFile)) {
    $local = require $localFile;
    if (is_array($local)) {
        foreach ($local as $k => $v) {
            if ($v !== null) {
                $defaults[$k] = $v;
            }
        }
    }
}
return $defaults;
