<?php
declare(strict_types=1);

$config = require __DIR__ . '/config/config.php';
date_default_timezone_set('UTC');

if (PHP_SAPI !== 'cli') {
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
    if ($pdo instanceof PDO) return $pdo;
    $dsn = sprintf('mysql:host=%s;port=%s;dbname=%s;charset=utf8mb4', $config['db_host'], $config['db_port'], $config['db_name']);
    $pdo = new PDO($dsn, $config['db_user'], $config['db_password'], [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false,
    ]);
    return $pdo;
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
    if (!is_array($data)) json_response(['ok' => false, 'error' => 'Invalid request body.'], 400);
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
    if (empty($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(32));
    return $_SESSION['csrf'];
}

function event_log(?int $userId, string $event, array $metadata = []): void
{
    $stmt = db()->prepare('INSERT INTO security_events (user_id,event_type,ip_prefix,device_summary,metadata_json) VALUES (?,?,?,?,?)');
    $ip = $_SERVER['REMOTE_ADDR'] ?? '';
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) $ip = preg_replace('/\.\d+$/', '.0', $ip);
    elseif (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) $ip = substr($ip, 0, 24);
    else $ip = null;
    $ua = substr((string)($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 255);
    $stmt->execute([$userId, $event, $ip ?: null, $ua ?: null, $metadata ? json_encode($metadata) : null]);
}

function rate_limited(string $scope, string $identity, int $limit, int $windowSeconds): bool
{
    $key = hash('sha256', $scope . '|' . $identity);
    $stmt = db()->prepare('SELECT attempts,window_started_at,locked_until FROM auth_attempts WHERE identifier_hash=?');
    $stmt->execute([$key]);
    $state = $stmt->fetch();
    $now = time();
    if ($state && $state['locked_until'] && strtotime($state['locked_until'] . ' UTC') > $now) return true;
    $fresh = !$state || strtotime($state['window_started_at'] . ' UTC') < $now - $windowSeconds;
    $attempts = $fresh ? 1 : (int)$state['attempts'] + 1;
    $lockedUntil = $attempts >= $limit ? gmdate('Y-m-d H:i:s', $now + $windowSeconds) : null;
    db()->prepare('INSERT INTO auth_attempts (identifier_hash,attempts,window_started_at,locked_until) VALUES (?,?,UTC_TIMESTAMP(),?) ON DUPLICATE KEY UPDATE attempts=VALUES(attempts),window_started_at=IF(VALUES(attempts)=1,UTC_TIMESTAMP(),window_started_at),locked_until=VALUES(locked_until)')
        ->execute([$key, $attempts, $lockedUntil]);
    return $attempts >= $limit;
}

function current_user(bool $required = true): ?array
{
    if (empty($_SESSION['user_id']) || empty($_SESSION['session_started'])) {
        if ($required) json_response(['ok' => false, 'error' => 'Please sign in.'], 401);
        return null;
    }
    global $config;
    $now = time();
    if ($now - (int)($_SESSION['last_seen'] ?? 0) > $config['session_idle_seconds'] || $now - (int)$_SESSION['session_started'] > $config['session_absolute_seconds']) {
        logout_session();
        if ($required) json_response(['ok' => false, 'error' => 'Your session expired. Sign in again.'], 401);
        return null;
    }
    $tokenHash = hash('sha256', session_id());
    $stmt = db()->prepare('SELECT u.user_id,u.full_name,u.email,u.role,u.account_status,s.session_row_id FROM users u JOIN user_sessions s ON s.user_id=u.user_id WHERE u.user_id=? AND s.session_token_hash=? AND s.revoked_at IS NULL AND s.expires_at>UTC_TIMESTAMP() LIMIT 1');
    $stmt->execute([(int)$_SESSION['user_id'], $tokenHash]);
    $user = $stmt->fetch();
    if (!$user || $user['account_status'] !== 'active') {
        logout_session();
        if ($required) json_response(['ok' => false, 'error' => 'Please sign in again.'], 401);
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
            db()->prepare('UPDATE user_sessions SET revoked_at=UTC_TIMESTAMP() WHERE session_token_hash=? AND revoked_at IS NULL')->execute([hash('sha256', session_id())]);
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
    if ($user['role'] !== 'admin') json_response(['ok' => false, 'error' => 'Not found.'], 404);
}

function smtp_write_all($socket, string $data): bool
{
    $offset = 0;
    $length = strlen($data);
    while ($offset < $length) {
        $written = @fwrite($socket, substr($data, $offset));
        if ($written === false || $written === 0) return false;
        $offset += $written;
    }
    return true;
}

function smtp_read_response($socket, array $expectedCodes): bool
{
    $finalCode = null;
    for ($lines = 0; $lines < 100; $lines++) {
        $line = @fgets($socket, 516);
        if ($line === false || !preg_match('/^(\d{3})([ -])/', $line, $match)) return false;
        $finalCode = (int)$match[1];
        if ($match[2] === ' ') {
            $meta = stream_get_meta_data($socket);
            return empty($meta['timed_out']) && in_array($finalCode, $expectedCodes, true);
        }
    }
    return false;
}

function smtp_command($socket, string $command, array $expectedCodes): bool
{
    if (str_contains($command, "\r") || str_contains($command, "\n")) return false;
    return smtp_write_all($socket, $command . "\r\n") && smtp_read_response($socket, $expectedCodes);
}

function send_token_email(string $email, string $subject, string $url): bool
{
    global $config;
    if (!filter_var($email, FILTER_VALIDATE_EMAIL) || preg_match('/[\r\n]/', $subject . $url)) return false;
    $body = "Use this one-time link within 30 minutes:\n\n" . $url . "\n";
    $transport = strtolower((string)($config['mail_transport'] ?? 'smtp'));
    $fromEmail = trim((string)($config['mail_from'] ?? ''));
    if (!filter_var($fromEmail, FILTER_VALIDATE_EMAIL)) return false;

    if ($transport === 'php_mail') {
        $headers = 'From: ' . $fromEmail . "\r\nContent-Type: text/plain; charset=UTF-8\r\n";
        return @mail($email, str_replace(["\r", "\n"], '', $subject), $body, $headers);
    }
    if ($transport !== 'smtp') return false;

    $host = trim((string)($config['smtp_host'] ?? ''));
    $port = (int)($config['smtp_port'] ?? 587);
    $security = strtolower((string)($config['smtp_security'] ?? 'starttls'));
    $useAuth = !empty($config['smtp_auth']);
    $username = (string)($config['smtp_username'] ?? '');
    $password = (string)($config['smtp_password'] ?? '');
    $timeout = max(3, min(30, (int)($config['smtp_timeout'] ?? 15)));
    if ($host === '' || preg_match('/[^a-zA-Z0-9.:-]/', $host) || $port < 1 || $port > 65535) return false;
    if (!in_array($security, ['starttls', 'smtps', 'none'], true)) return false;
    if ($security === 'none' && ($config['app_env'] !== 'development' || !in_array(strtolower($host), ['localhost', '127.0.0.1', '::1'], true))) return false;
    if ($useAuth && ($username === '' || $password === '')) return false;

    $stage = 'connect';
    $socket = null;
    try {
        $tlsOptions = [
            'verify_peer' => true,
            'verify_peer_name' => true,
            'allow_self_signed' => false,
            'peer_name' => $host,
            'SNI_enabled' => true,
        ];
        $context = stream_context_create(['ssl' => $tlsOptions]);
        $socketHost = filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) ? '[' . $host . ']' : $host;
        $scheme = $security === 'smtps' ? 'ssl://' : 'tcp://';
        $socket = @stream_socket_client($scheme . $socketHost . ':' . $port, $errno, $errstr, $timeout, STREAM_CLIENT_CONNECT, $context);
        if ($socket === false) throw new RuntimeException('connect');
        stream_set_timeout($socket, $timeout);
        if (!smtp_read_response($socket, [220])) throw new RuntimeException('greeting');

        $clientName = (string)(parse_url((string)($config['app_url'] ?? ''), PHP_URL_HOST) ?: 'localhost');
        if (!preg_match('/^[a-zA-Z0-9.-]+$/', $clientName)) $clientName = 'localhost';
        $stage = 'ehlo';
        if (!smtp_command($socket, 'EHLO ' . $clientName, [250])) throw new RuntimeException('ehlo');
        if ($security === 'starttls') {
            $stage = 'starttls';
            if (!smtp_command($socket, 'STARTTLS', [220])) throw new RuntimeException('starttls');
            $crypto = @stream_socket_enable_crypto($socket, true, STREAM_CRYPTO_METHOD_TLS_CLIENT);
            if ($crypto !== true || !smtp_command($socket, 'EHLO ' . $clientName, [250])) throw new RuntimeException('tls');
        }
        if ($useAuth) {
            $stage = 'auth';
            $authMethod = strtoupper((string)($config['smtp_auth_method'] ?? 'LOGIN'));
            if ($authMethod === 'PLAIN') {
                if (!smtp_command($socket, 'AUTH PLAIN ' . base64_encode("\0" . $username . "\0" . $password), [235])) throw new RuntimeException('auth');
            } elseif ($authMethod === 'LOGIN') {
                if (!smtp_command($socket, 'AUTH LOGIN', [334]) || !smtp_command($socket, base64_encode($username), [334]) || !smtp_command($socket, base64_encode($password), [235])) throw new RuntimeException('auth');
            } else {
                throw new RuntimeException('auth');
            }
        }

        $stage = 'envelope';
        if (!smtp_command($socket, 'MAIL FROM:<' . $fromEmail . '>', [250]) || !smtp_command($socket, 'RCPT TO:<' . $email . '>', [250, 251]) || !smtp_command($socket, 'DATA', [354])) throw new RuntimeException('envelope');
        $fromName = trim(str_replace(["\r", "\n"], '', (string)($config['mail_from_name'] ?? 'KeyNest')));
        $fromName = function_exists('mb_encode_mimeheader') ? mb_encode_mimeheader($fromName, 'UTF-8') : $fromName;
        $safeSubject = str_replace(["\r", "\n"], '', $subject);
        $safeSubject = function_exists('mb_encode_mimeheader') ? mb_encode_mimeheader($safeSubject, 'UTF-8') : $safeSubject;
        $messageIdHost = preg_replace('/[^a-zA-Z0-9.-]/', '', $host) ?: 'localhost';
        $headers = [
            'Date: ' . gmdate('D, d M Y H:i:s') . ' +0000',
            'From: ' . ($fromName !== '' ? $fromName . ' ' : '') . '<' . $fromEmail . '>',
            'To: <' . $email . '>',
            'Subject: ' . $safeSubject,
            'Message-ID: <' . bin2hex(random_bytes(16)) . '@' . $messageIdHost . '>',
            'MIME-Version: 1.0',
            'Content-Type: text/plain; charset=UTF-8',
            'Content-Transfer-Encoding: 8bit',
            'X-Mailer: KeyNest',
        ];
        $normalizedBody = str_replace(["\r\n", "\r"], "\n", $body);
        $normalizedBody = preg_replace('/^\./m', '..', $normalizedBody) ?? $normalizedBody;
        $payload = implode("\r\n", $headers) . "\r\n\r\n" . str_replace("\n", "\r\n", $normalizedBody) . "\r\n.\r\n";
        $stage = 'message';
        if (!smtp_write_all($socket, $payload) || !smtp_read_response($socket, [250])) throw new RuntimeException('message');
        @smtp_write_all($socket, "QUIT\r\n");
        return true;
    } catch (Throwable $e) {
        error_log('KeyNest SMTP delivery failed at stage ' . $stage . '.');
        return false;
    } finally {
        if (is_resource($socket)) fclose($socket);
    }
}
