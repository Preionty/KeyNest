<?php
declare(strict_types=1);

$config = require __DIR__ . '/config/config.php';
date_default_timezone_set('UTC');

$autoload = dirname(__DIR__) . '/vendor/autoload.php';
if (is_file($autoload)) {
    require_once $autoload;
}

require_once __DIR__ . '/services/Mailer.php';
require_once __DIR__ . '/services/Totp.php';
require_once __DIR__ . '/services/Biometrics.php';

function is_dev_debug(): bool
{
    global $config;
    return ($config['app_env'] ?? 'production') === 'development' && !empty($config['app_debug']);
}

function app_log(string $level, string $message, array $context = []): void
{
    $logFile = dirname(__DIR__) . '/storage/keynest_error.log';
    $line = '[' . gmdate('Y-m-d H:i:s') . ' UTC] [' . strtoupper($level) . '] ' . $message;
    if ($context) {
        $line .= ' ' . json_encode($context, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    }
    @file_put_contents($logFile, $line . PHP_EOL, FILE_APPEND | LOCK_EX);
    error_log('KeyNest: ' . $message);
}

if (PHP_SAPI !== 'cli') {
    if (!headers_sent()) {
        header('X-Content-Type-Options: nosniff');
        header('X-Frame-Options: DENY');
        header('Referrer-Policy: strict-origin-when-cross-origin');
        header('Permissions-Policy: camera=(self), microphone=(), geolocation=()');
    }
    session_name($config['session_name']);
    session_set_cookie_params([
        'lifetime' => 0,
        'path' => '/',
        'secure' => (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off'),
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');
    session_start();
}

function db(): PDO
{
    static $pdo;
    global $config;
    if ($pdo instanceof PDO) {
        return $pdo;
    }
    $dsn = sprintf(
        'mysql:host=%s;port=%s;dbname=%s;charset=utf8mb4',
        $config['db_host'],
        $config['db_port'],
        $config['db_name']
    );
    $pdo = new PDO($dsn, $config['db_user'], $config['db_password'], [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false,
        PDO::ATTR_TIMEOUT => 5,
    ]);
    return $pdo;
}

function app_secret(): string
{
    static $secret;
    if ($secret !== null) {
        return $secret;
    }
    global $config;
    $configured = trim((string)($config['app_secret'] ?? ''));
    if ($configured !== '' && strlen($configured) >= 32) {
        $secret = $configured;
        return $secret;
    }
    $secretFile = dirname(__DIR__) . '/storage/.app_secret';
    if (is_file($secretFile)) {
        $read = trim((string)@file_get_contents($secretFile));
        if (strlen($read) >= 32) {
            $secret = $read;
            return $secret;
        }
    }
    $generated = bin2hex(random_bytes(32));
    $dir = dirname($secretFile);
    if (is_dir($dir) && is_writable($dir)) {
        @file_put_contents($secretFile, $generated, LOCK_EX);
    }
    $secret = $generated;
    return $secret;
}

function auth_password_algorithm(): string
{
    return defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_DEFAULT;
}

function json_response(array $body, int $status = 200): never
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo json_encode($body, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}

function input_json(): array
{
    $body = file_get_contents('php://input');
    $data = json_decode($body ?: '[]', true);
    if (!is_array($data)) {
        json_response(['ok' => false, 'error' => 'Invalid request body.'], 400);
    }
    return $data;
}

function require_csrf(): void
{
    $provided = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
    if (!isset($_SESSION['csrf']) || !is_string($provided) || !hash_equals($_SESSION['csrf'], $provided)) {
        json_response(['ok' => false, 'error' => 'Your session expired. Refresh and try again.'], 419);
    }
}

function csrf_token(): string
{
    if (empty($_SESSION['csrf'])) {
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf'];
}

function client_ip_prefix(): ?string
{
    $ip = $_SERVER['REMOTE_ADDR'] ?? '';
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        return preg_replace('/\.\d+$/', '.0', $ip);
    }
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
        return substr($ip, 0, 24);
    }
    return null;
}

function parse_user_agent(?string $ua): array
{
    $ua = (string)$ua;
    $browser = 'Browser';
    if (preg_match('/Edg\//', $ua)) {
        $browser = 'Microsoft Edge';
    } elseif (preg_match('/OPR\//', $ua)) {
        $browser = 'Opera';
    } elseif (preg_match('/Firefox\//', $ua)) {
        $browser = 'Firefox';
    } elseif (preg_match('/Chrome\//', $ua)) {
        $browser = 'Chrome';
    } elseif (preg_match('/Safari\//', $ua)) {
        $browser = 'Safari';
    }

    $os = 'Desktop';
    if (preg_match('/Windows NT/i', $ua)) {
        $os = 'Windows';
    } elseif (preg_match('/Android/i', $ua)) {
        $os = 'Android';
    } elseif (preg_match('/iPhone|iPad|iPod/i', $ua)) {
        $os = 'iOS';
    } elseif (preg_match('/Mac OS X/i', $ua)) {
        $os = 'macOS';
    } elseif (preg_match('/Linux/i', $ua)) {
        $os = 'Linux';
    }

    return [
        'browser' => $browser,
        'os' => $os,
        'summary' => $browser . ' · ' . $os,
    ];
}

function event_log(?int $userId, string $event, array $metadata = []): void
{
    $stmt = db()->prepare('INSERT INTO security_events (user_id,event_type,ip_prefix,device_summary,metadata_json) VALUES (?,?,?,?,?)');
    $ip = client_ip_prefix();
    $ua = substr((string)($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 255);
    $stmt->execute([$userId, $event, $ip, $ua ?: null, $metadata ? json_encode($metadata) : null]);
}

function check_rate_limit(string $scope, string $identity): bool
{
    $key = hash('sha256', $scope . '|' . $identity);
    $stmt = db()->prepare('SELECT locked_until FROM auth_attempts WHERE identifier_hash=?');
    $stmt->execute([$key]);
    $state = $stmt->fetch();
    return (bool)($state && $state['locked_until'] && strtotime($state['locked_until'] . ' UTC') > time());
}

function record_rate_failure(string $scope, string $identity, int $limit, int $windowSeconds): bool
{
    $key = hash('sha256', $scope . '|' . $identity);
    $stmt = db()->prepare('SELECT attempts,window_started_at,locked_until FROM auth_attempts WHERE identifier_hash=?');
    $stmt->execute([$key]);
    $state = $stmt->fetch();
    $now = time();
    if ($state && $state['locked_until'] && strtotime($state['locked_until'] . ' UTC') > $now) {
        return true;
    }
    $fresh = !$state || strtotime($state['window_started_at'] . ' UTC') < $now - $windowSeconds;
    $attempts = $fresh ? 1 : (int)$state['attempts'] + 1;
    $lockedUntil = $attempts >= $limit ? gmdate('Y-m-d H:i:s', $now + $windowSeconds) : null;
    db()->prepare('INSERT INTO auth_attempts (identifier_hash,attempts,window_started_at,locked_until) VALUES (?,?,UTC_TIMESTAMP(),?) ON DUPLICATE KEY UPDATE attempts=VALUES(attempts),window_started_at=IF(VALUES(attempts)=1,UTC_TIMESTAMP(),window_started_at),locked_until=VALUES(locked_until)')
        ->execute([$key, $attempts, $lockedUntil]);
    return $attempts >= $limit;
}

function clear_rate_limit(string $scope, string $identity): void
{
    $key = hash('sha256', $scope . '|' . $identity);
    db()->prepare('DELETE FROM auth_attempts WHERE identifier_hash=?')->execute([$key]);
}

function rate_limited(string $scope, string $identity, int $limit, int $windowSeconds): bool
{
    return record_rate_failure($scope, $identity, $limit, $windowSeconds);
}

function create_otp_code(?int $userId, string $purpose, string $targetEmail, int $ttlMinutes = 15): array
{
    $normEmail = mb_strtolower(trim($targetEmail), 'UTF-8');
    $code = str_pad((string)random_int(0, 999999), 6, '0', STR_PAD_LEFT);
    $hash = hash_hmac('sha256', $purpose . '|' . $normEmail . '|' . $code, app_secret());
    $pdo = db();
    // Keep a new code pending (used_at is non-NULL) until SMTP accepts it.
    // This preserves a previously delivered code if sending the replacement fails.
    $pdo->prepare('INSERT INTO email_otp_codes (user_id,purpose,target_email,code_hash,expires_at,used_at) VALUES (?,?,?,?,DATE_ADD(UTC_TIMESTAMP(),INTERVAL ? MINUTE),UTC_TIMESTAMP())')
        ->execute([$userId, $purpose, $normEmail, $hash, $ttlMinutes]);
    return ['code' => $code, 'otp_id' => (int)$pdo->lastInsertId(), 'purpose' => $purpose, 'email' => $normEmail];
}

function finalize_otp_delivery(array $otp, bool $delivered): bool
{
    $otpId = (int)($otp['otp_id'] ?? 0);
    $purpose = (string)($otp['purpose'] ?? '');
    $email = mb_strtolower(trim((string)($otp['email'] ?? '')), 'UTF-8');
    if ($otpId < 1 || $purpose === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
        return false;
    }
    if (!$delivered) {
        return true; // The pending row remains inactive; earlier delivered codes stay usable.
    }

    $pdo = db();
    $pdo->beginTransaction();
    try {
        $pending = $pdo->prepare('SELECT otp_id FROM email_otp_codes WHERE otp_id=? AND purpose=? AND target_email=? AND used_at IS NOT NULL AND expires_at>UTC_TIMESTAMP() FOR UPDATE');
        $pending->execute([$otpId, $purpose, $email]);
        if (!$pending->fetchColumn()) {
            $pdo->rollBack();
            return false;
        }
        $pdo->prepare('UPDATE email_otp_codes SET used_at=UTC_TIMESTAMP() WHERE target_email=? AND purpose=? AND otp_id<>? AND used_at IS NULL')
            ->execute([$email, $purpose, $otpId]);
        $pdo->prepare('UPDATE email_otp_codes SET used_at=NULL,attempts=0 WHERE otp_id=? AND purpose=? AND target_email=?')
            ->execute([$otpId, $purpose, $email]);
        $pdo->commit();
        return true;
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        throw $e;
    }
}

function otp_resend_cooldown(string $purpose, string $targetEmail, int $seconds = 60): int
{
    $stmt = db()->prepare('SELECT TIMESTAMPDIFF(SECOND, created_at, CURRENT_TIMESTAMP()) FROM email_otp_codes WHERE target_email=? AND purpose=? AND used_at IS NULL AND attempts<max_attempts AND expires_at>UTC_TIMESTAMP() ORDER BY otp_id DESC LIMIT 1');
    $stmt->execute([mb_strtolower(trim($targetEmail), 'UTF-8'), $purpose]);
    $age = $stmt->fetchColumn();
    return ($age === false || $age === null) ? 0 : max(0, $seconds - (int)$age);
}

function verify_otp_code(string $purpose, string $targetEmail, string $code): array
{
    $normEmail = mb_strtolower(trim($targetEmail), 'UTF-8');
    $cleanCode = preg_replace('/\s+/', '', $code);
    if (!preg_match('/^\d{6}$/', $cleanCode)) {
        return ['ok' => false, 'error' => 'Enter the 6-digit verification code.'];
    }
    $pdo = db();
    $pdo->beginTransaction();
    $stmt = $pdo->prepare('SELECT otp_id,user_id,target_email,code_hash,attempts,max_attempts,expires_at FROM email_otp_codes WHERE target_email=? AND purpose=? AND used_at IS NULL ORDER BY otp_id DESC LIMIT 1 FOR UPDATE');
    $stmt->execute([$normEmail, $purpose]);
    $row = $stmt->fetch();
    if (!$row) {
        $pdo->rollBack();
        return ['ok' => false, 'error' => 'No active verification code was found. Request a new code.'];
    }
    if (strtotime($row['expires_at'] . ' UTC') <= time()) {
        $pdo->prepare('UPDATE email_otp_codes SET used_at=UTC_TIMESTAMP() WHERE otp_id=?')->execute([$row['otp_id']]);
        $pdo->commit();
        return ['ok' => false, 'error' => 'This verification code has expired. Request a fresh one.'];
    }
    if ((int)$row['attempts'] >= (int)$row['max_attempts']) {
        $pdo->prepare('UPDATE email_otp_codes SET used_at=UTC_TIMESTAMP() WHERE otp_id=?')->execute([$row['otp_id']]);
        $pdo->commit();
        return ['ok' => false, 'error' => 'Too many incorrect code attempts. Request a new code.'];
    }
    $expectedHash = hash_hmac('sha256', $purpose . '|' . $normEmail . '|' . $cleanCode, app_secret());
    // Accept an unexpired code generated before the HMAC upgrade, then consume it normally.
    $legacyHash = hash('sha256', $purpose . '|' . $normEmail . '|' . $cleanCode);
    if (!hash_equals($row['code_hash'], $expectedHash) && !hash_equals($row['code_hash'], $legacyHash)) {
        $pdo->prepare('UPDATE email_otp_codes SET attempts=attempts+1 WHERE otp_id=?')->execute([$row['otp_id']]);
        $remaining = max(0, (int)$row['max_attempts'] - ((int)$row['attempts'] + 1));
        $pdo->commit();
        return ['ok' => false, 'error' => $remaining > 0 ? "Incorrect verification code. {$remaining} attempt(s) left." : 'Too many incorrect code attempts. Request a new code.'];
    }
    $pdo->prepare('UPDATE email_otp_codes SET used_at=UTC_TIMESTAMP() WHERE otp_id=?')->execute([$row['otp_id']]);
    $pdo->commit();
    return ['ok' => true, 'otp' => $row];
}

function notify_user(int $userId, string $severity, string $title, string $message, bool $sendEmail = true, array $metaRows = []): void
{
    global $config;
    $pdo = db();
    $pdo->prepare('INSERT INTO security_notifications (user_id,severity,title,message) VALUES (?,?,?,?)')
        ->execute([$userId, $severity, mb_substr($title, 0, 160), mb_substr($message, 0, 500)]);

    if ($sendEmail && Mailer::isSmtpConfigured($config)) {
        $stmt = $pdo->prepare('SELECT email,security_alerts_email FROM users WHERE user_id=? LIMIT 1');
        $stmt->execute([$userId]);
        $u = $stmt->fetch();
        if ($u && !empty($u['security_alerts_email'])) {
            Mailer::sendSecurityAlert($config, $u['email'], 'KeyNest Security Alert: ' . $title, $title, $message, $metaRows);
        }
    }
}

function trusted_device_cookie_name(): string
{
    return 'KEYNEST_TD';
}

function issue_trusted_device(int $userId, string $deviceLabel, string $ua): void
{
    global $config;
    $days = max(1, (int)($config['trusted_device_days'] ?? 30));
    $raw = bin2hex(random_bytes(32));
    $hash = hash('sha256', $raw);
    $parsed = parse_user_agent($ua);
    db()->prepare('INSERT INTO trusted_devices (user_id,token_hash,device_label,browser_summary,ip_prefix,trusted_until) VALUES (?,?,?,?,?,DATE_ADD(UTC_TIMESTAMP(),INTERVAL ? DAY))')
        ->execute([$userId, $hash, mb_substr($deviceLabel ?: $parsed['os'], 0, 120), $parsed['summary'], client_ip_prefix(), $days]);

    setcookie(trusted_device_cookie_name(), $raw, [
        'expires' => time() + ($days * 86400),
        'path' => '/',
        'secure' => (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off'),
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
}

function has_valid_trusted_device(int $userId): bool
{
    $raw = $_COOKIE[trusted_device_cookie_name()] ?? '';
    if (!is_string($raw) || !preg_match('/^[a-f0-9]{64}$/', $raw)) {
        return false;
    }
    $hash = hash('sha256', $raw);
    $stmt = db()->prepare('SELECT device_id FROM trusted_devices WHERE user_id=? AND token_hash=? AND revoked_at IS NULL AND trusted_until>UTC_TIMESTAMP() LIMIT 1');
    $stmt->execute([$userId, $hash]);
    $row = $stmt->fetch();
    if (!$row) {
        return false;
    }
    db()->prepare('UPDATE trusted_devices SET last_used_at=UTC_TIMESTAMP(), ip_prefix=? WHERE device_id=?')
        ->execute([client_ip_prefix(), $row['device_id']]);
    return true;
}

function current_user(bool $required = true): ?array
{
    if (empty($_SESSION['user_id']) || empty($_SESSION['session_started'])) {
        if ($required) {
            json_response(['ok' => false, 'error' => 'Please sign in.'], 401);
        }
        return null;
    }
    global $config;
    $now = time();
    if ($now - (int)($_SESSION['last_seen'] ?? 0) > $config['session_idle_seconds'] || $now - (int)$_SESSION['session_started'] > $config['session_absolute_seconds']) {
        logout_session();
        if ($required) {
            json_response(['ok' => false, 'error' => 'Your session expired. Sign in again.'], 401);
        }
        return null;
    }
    $tokenHash = hash('sha256', session_id());
    $stmt = db()->prepare(
        'SELECT u.user_id,u.full_name,u.email,u.role,u.account_status,u.totp_enabled,u.face_auth_enabled,u.security_alerts_email,u.auto_lock_minutes,u.last_login_at,s.session_row_id '
        . 'FROM users u JOIN user_sessions s ON s.user_id=u.user_id '
        . 'WHERE u.user_id=? AND s.session_token_hash=? AND s.revoked_at IS NULL AND s.expires_at>UTC_TIMESTAMP() LIMIT 1'
    );
    $stmt->execute([(int)$_SESSION['user_id'], $tokenHash]);
    $user = $stmt->fetch();
    if (!$user || $user['account_status'] !== 'active') {
        logout_session();
        if ($required) {
            json_response(['ok' => false, 'error' => 'Please sign in again.'], 401);
        }
        return null;
    }
    $_SESSION['last_seen'] = $now;
    db()->prepare('UPDATE user_sessions SET last_active_at=UTC_TIMESTAMP() WHERE session_row_id=?')->execute([$user['session_row_id']]);
    return $user;
}

function logout_session(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        if (!empty($_SESSION['user_id'])) {
            db()->prepare('UPDATE user_sessions SET revoked_at=UTC_TIMESTAMP() WHERE session_token_hash=? AND revoked_at IS NULL')
                ->execute([hash('sha256', session_id())]);
        }
        $_SESSION = [];
        if (ini_get('session.use_cookies')) {
            $p = session_get_cookie_params();
            setcookie(session_name(), '', time() - 42000, $p['path'], $p['domain'] ?? '', $p['secure'], $p['httponly']);
        }
        session_destroy();
    }
}

function require_admin(array $user): void
{
    if ($user['role'] !== 'admin') {
        json_response(['ok' => false, 'error' => 'Not found.'], 404);
    }
}

function send_token_email(string $email, string $subject, string $url): bool
{
    global $config;
    $body = "Use this one-time link within 30 minutes:\n\n" . $url . "\n";
    return Mailer::send($config, $email, $subject, $body);
}
