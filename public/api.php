<?php
declare(strict_types=1);
require dirname(__DIR__) . '/app/bootstrap.php';

$action = (string)($_GET['action'] ?? '');
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$allowedMethods = [
    'csrf' => ['GET'],
    'register' => ['POST'],
    'verify-email' => ['POST'],
    'resend-verification' => ['POST'],
    'login' => ['POST'],
    'login-2fa' => ['POST'],
    'login-face' => ['POST'],
    'logout' => ['POST'],
    'me' => ['GET'],
    'forgot-account-password' => ['POST'],
    'reset-account-password' => ['POST'],
    'vault' => ['GET', 'POST'],
    'vault-rekey' => ['POST'],
    'item-save' => ['POST'],
    'item-delete' => ['POST'],
    'recovery-save' => ['POST'],
    'recovery-revoke' => ['POST'],
    '2fa-setup' => ['POST'],
    '2fa-enable' => ['POST'],
    '2fa-disable' => ['POST'],
    '2fa-backup-regenerate' => ['POST'],
    'face-status' => ['GET'],
    'face-enroll' => ['POST'],
    'face-verify-stepup' => ['POST'],
    'face-remove' => ['POST'],
    'sessions' => ['GET'],
    'session-revoke' => ['POST'],
    'sessions-revoke-others' => ['POST'],
    'trusted-devices' => ['GET'],
    'trusted-device-trust-current' => ['POST'],
    'trusted-device-revoke' => ['POST'],
    'events' => ['GET'],
    'notifications' => ['GET'],
    'notifications-read' => ['POST'],
    'profile' => ['GET', 'POST'],
    'change-account-password' => ['POST'],
    'email-change-request' => ['POST'],
    'email-change-confirm' => ['POST'],
    'emergency-list' => ['GET'],
    'emergency-save' => ['POST'],
    'emergency-delete' => ['POST'],
    'emergency-request' => ['POST'],
    'emergency-respond' => ['POST'],
    'emergency-claim' => ['POST'],
    'admin-overview' => ['GET'],
    'admin-users' => ['GET'],
    'admin-status' => ['POST'],
    'admin-revoke-sessions' => ['POST'],
    'admin-events' => ['GET'],
];

if (!isset($allowedMethods[$action])) {
    json_response(['ok' => false, 'error' => 'Endpoint not found.'], 404);
}
if (!in_array($method, $allowedMethods[$action], true)) {
    json_response(['ok' => false, 'error' => 'Method not allowed.'], 405);
}
if ($method === 'GET' && $action === 'csrf') {
    json_response(['ok' => true, 'csrf' => csrf_token()]);
}
if ($method !== 'GET') {
    require_csrf();
}
$data = $method === 'GET' ? $_GET : input_json();

function complete_user_login(array $userRow, string $deviceLabel, string $authMethod = 'password', bool $trustDevice = false): array
{
    global $config;
    $pdo = db();
    $userId = (int)$userRow['user_id'];
    $uaRaw = substr((string)($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 255);
    $uaParsed = parse_user_agent($uaRaw);
    $ipPrefix = client_ip_prefix();

    $knownStmt = $pdo->prepare('SELECT COUNT(*) FROM user_sessions WHERE user_id=?');
    $knownStmt->execute([$userId]);
    $hadSessions = (int)$knownStmt->fetchColumn() > 0;

    $sameDeviceStmt = $pdo->prepare('SELECT COUNT(*) FROM user_sessions WHERE user_id=? AND user_agent_summary=?');
    $sameDeviceStmt->execute([$userId, $uaRaw]);
    $knownDevice = (int)$sameDeviceStmt->fetchColumn() > 0;

    $sameIpStmt = $pdo->prepare('SELECT COUNT(*) FROM user_sessions WHERE user_id=? AND (ip_prefix<=>?)');
    $sameIpStmt->execute([$userId, $ipPrefix]);
    $knownIp = (int)$sameIpStmt->fetchColumn() > 0;

    session_regenerate_id(true);
    $_SESSION = [
        'user_id' => $userId,
        'session_started' => time(),
        'last_seen' => time(),
        'csrf' => bin2hex(random_bytes(32)),
    ];
    $sidHash = hash('sha256', session_id());
    $label = substr(trim($deviceLabel) !== '' ? trim($deviceLabel) : $uaParsed['os'], 0, 120);

    $pdo->prepare('INSERT INTO user_sessions (user_id,session_token_hash,device_label,user_agent_summary,ip_prefix,expires_at) VALUES (?,?,?,?,?,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 12 HOUR))')
        ->execute([$userId, $sidHash, $label, $uaRaw, $ipPrefix]);
    $pdo->prepare('UPDATE users SET last_login_at=UTC_TIMESTAMP(), last_login_ip=? WHERE user_id=?')
        ->execute([$ipPrefix, $userId]);

    if ($trustDevice) {
        issue_trusted_device($userId, $label, $uaRaw);
    }

    $isNewDeviceOrIp = $hadSessions && (!$knownDevice || !$knownIp);
    $eventType = $authMethod === 'face'
        ? 'face_login_succeeded'
        : ($isNewDeviceOrIp ? 'new_device_login' : 'login_succeeded');
    event_log($userId, $eventType, ['method' => $authMethod, 'browser' => $uaParsed['browser'], 'os' => $uaParsed['os']]);

    if ($isNewDeviceOrIp) {
        notify_user(
            $userId,
            'warning',
            'New sign-in detected',
            "Your KeyNest account was signed in from {$uaParsed['summary']}" . ($ipPrefix ? " ({$ipPrefix})" : '') . '.',
            true,
            [
                'Device' => $uaParsed['summary'],
                'IP Network' => $ipPrefix ?: 'Local / Hidden',
                'Method' => ucfirst($authMethod),
                'Time (UTC)' => gmdate('Y-m-d H:i:s') . ' UTC',
            ]
        );
    }

    return [
        'ok' => true,
        'user' => [
            'id' => $userId,
            'name' => $userRow['full_name'],
            'email' => $userRow['email'],
            'role' => $userRow['role'],
            'totp_enabled' => !empty($userRow['totp_enabled']),
            'face_auth_enabled' => !empty($userRow['face_auth_enabled']),
            'security_alerts_email' => isset($userRow['security_alerts_email']) ? (bool)$userRow['security_alerts_email'] : true,
            'auto_lock_minutes' => (int)($userRow['auto_lock_minutes'] ?? 5),
        ],
        'csrf' => $_SESSION['csrf'],
    ];
}

function user_can_show_dev_tokens(array $config): bool
{
    return ($config['app_env'] ?? 'production') === 'development'
        && (!empty($config['dev_show_tokens']) || !Mailer::isSmtpConfigured($config));
}

try {
    switch ($action) {
        case 'register': {
            $name = trim((string)($data['full_name'] ?? ''));
            $email = trim((string)($data['email'] ?? ''));
            $emailNorm = mb_strtolower($email, 'UTF-8');
            $password = (string)($data['password'] ?? '');
            if (mb_strlen($name) < 2 || mb_strlen($name) > 120 || !filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($password) < 12 || strlen($password) > 72) {
                json_response(['ok' => false, 'error' => 'Enter a name, valid email, and account password between 12 and 72 bytes.'], 422);
            }
            $hash = password_hash($password, auth_password_algorithm());
            $pdo = db();
            $uid = 0;
            $token = bin2hex(random_bytes(32));
            try {
                $pdo->beginTransaction();
                $stmt = $pdo->prepare('INSERT INTO users (full_name,email,email_normalized,auth_password_hash) VALUES (?,?,?,?)');
                $stmt->execute([$name, $email, $emailNorm, $hash]);
                $uid = (int)$pdo->lastInsertId();
                $pdo->prepare('INSERT INTO email_verification_tokens (user_id,token_hash,expires_at) VALUES (?,?,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 30 MINUTE))')
                    ->execute([$uid, hash('sha256', $token)]);
                $pdo->commit();
            } catch (PDOException $e) {
                if ($pdo->inTransaction()) {
                    $pdo->rollBack();
                }
                if ((string)$e->getCode() === '23000') {
                    $existingStmt = $pdo->prepare('SELECT user_id,email,email_verified_at FROM users WHERE email_normalized=? LIMIT 1');
                    $existingStmt->execute([$emailNorm]);
                    $existing = $existingStmt->fetch();
                    if ($existing) {
                        if (!$existing['email_verified_at']) {
                            $token = bin2hex(random_bytes(32));
                            $pdo->prepare('UPDATE email_verification_tokens SET used_at=UTC_TIMESTAMP() WHERE user_id=? AND used_at IS NULL')->execute([$existing['user_id']]);
                            $pdo->prepare('INSERT INTO email_verification_tokens (user_id,token_hash,expires_at) VALUES (?,?,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 30 MINUTE))')
                                ->execute([$existing['user_id'], hash('sha256', $token)]);
                            $otp = create_otp_code((int)$existing['user_id'], 'register_verify', $existing['email'], (int)($config['otp_ttl_minutes'] ?? 15));
                            $url = $config['app_url'] . '/verify.html#token=' . rawurlencode($token);
                            if (user_can_show_dev_tokens($config) && !Mailer::isSmtpConfigured($config)) {
                                json_response([
                                    'ok' => true,
                                    'verification_required' => true,
                                    'email' => $existing['email'],
                                    'message' => 'An unverified account exists. Enter the 6-digit code below or open the local verification link.',
                                    'development_otp' => $otp,
                                    'development_verification_link' => $url,
                                ]);
                            }
                            if (!Mailer::sendOtp($config, $existing['email'], 'Your KeyNest verification code: ' . $otp, 'Verify your KeyNest account', $otp, 'Enter this 6-digit code in KeyNest to activate your account.', $url, 'Verify Email Address', (int)($config['otp_ttl_minutes'] ?? 15))) {
                                $smtpErr = Mailer::getLastError();
                                if (user_can_show_dev_tokens($config)) {
                                    json_response([
                                        'ok' => true,
                                        'verification_required' => true,
                                        'email' => $existing['email'],
                                        'message' => 'SMTP delivery failed (' . ($smtpErr ?: 'see storage/keynest_error.log') . '). Use this local development OTP.',
                                        'development_otp' => $otp,
                                        'development_verification_link' => $url,
                                    ]);
                                }
                                json_response(['ok' => false, 'code' => 'email_delivery_failed', 'error' => is_dev_debug() ? ('SMTP delivery failed: ' . $smtpErr) : 'Could not send the verification email. Check SMTP settings.'], 503);
                            }
                            json_response(['ok' => true, 'verification_required' => true, 'email' => $existing['email'], 'message' => 'A fresh 6-digit verification code was sent to your email.']);
                        }
                        if (($config['app_env'] ?? 'production') === 'development') {
                            json_response(['ok' => false, 'code' => 'account_exists', 'error' => 'An account with this email already exists. Sign in, or reset the account password if needed.'], 409);
                        }
                        json_response(['ok' => true, 'message' => 'If this account needs verification, a code has been sent.']);
                    }
                    throw $e;
                }
                throw $e;
            }

            $otp = create_otp_code($uid, 'register_verify', $email, (int)($config['otp_ttl_minutes'] ?? 15));
            $url = $config['app_url'] . '/verify.html#token=' . rawurlencode($token);
            $result = [
                'ok' => true,
                'verification_required' => true,
                'email' => $email,
                'message' => 'Account created! Enter the 6-digit verification code sent to your email.',
            ];

            if (Mailer::isSmtpConfigured($config)) {
                $sent = Mailer::sendOtp(
                    $config,
                    $email,
                    'Your KeyNest verification code: ' . $otp,
                    'Verify your KeyNest account',
                    $otp,
                    'Welcome to KeyNest. Enter this 6-digit verification code to verify your email address before signing in.',
                    $url,
                    'Verify Email Address',
                    (int)($config['otp_ttl_minutes'] ?? 15)
                );
                if (!$sent) {
                    $smtpErr = Mailer::getLastError();
                    if (user_can_show_dev_tokens($config)) {
                        $result['message'] = 'Account created. SMTP delivery failed (' . ($smtpErr ?: 'see storage/keynest_error.log') . '), so your local development OTP is shown below.';
                        $result['development_otp'] = $otp;
                        $result['development_verification_link'] = $url;
                    } else {
                        event_log($uid, 'registration_created');
                        json_response(['ok' => false, 'code' => 'email_delivery_failed', 'error' => is_dev_debug() ? ('Your account was created, but SMTP failed: ' . $smtpErr) : 'Your account was created, but KeyNest could not send the verification email. Check SMTP settings.'], 503);
                    }
                }
            } elseif (user_can_show_dev_tokens($config)) {
                $result['message'] = 'Account created. Configure SMTP in .env for real emails, or use this local development OTP code.';
                $result['development_otp'] = $otp;
                $result['development_verification_link'] = $url;
            } else {
                json_response(['ok' => false, 'code' => 'email_delivery_failed', 'error' => 'SMTP is not configured. Configure SMTP_* settings in .env or app/config/local.php.'], 503);
            }

            event_log($uid, 'registration_created');
            json_response($result, 201);
        }

        case 'verify-email': {
            $token = trim((string)($data['token'] ?? ''));
            $email = mb_strtolower(trim((string)($data['email'] ?? '')), 'UTF-8');
            $otp = trim((string)($data['otp'] ?? ''));
            $pdo = db();

            if ($otp !== '' && $email !== '') {
                $ip = (string)($_SERVER['REMOTE_ADDR'] ?? 'unknown');
                if (check_rate_limit('verify-otp', $email . '|' . $ip)) {
                    json_response(['ok' => false, 'error' => 'Too many failed verification attempts. Wait 15 minutes or request a new code.'], 429);
                }
                $check = verify_otp_code('register_verify', $email, $otp);
                if (!$check['ok']) {
                    record_rate_failure('verify-otp', $email . '|' . $ip, 10, 900);
                    json_response(['ok' => false, 'error' => $check['error']], 422);
                }
                clear_rate_limit('verify-otp', $email . '|' . $ip);
                $userId = (int)$check['otp']['user_id'];
                $pdo->beginTransaction();
                $pdo->prepare('UPDATE users SET email_verified_at=COALESCE(email_verified_at,UTC_TIMESTAMP()) WHERE user_id=?')->execute([$userId]);
                $pdo->prepare('UPDATE email_verification_tokens SET used_at=UTC_TIMESTAMP() WHERE user_id=? AND used_at IS NULL')->execute([$userId]);
                $pdo->commit();
                event_log($userId, 'email_verified', ['method' => 'otp']);
                notify_user($userId, 'info', 'Email address verified', 'Your KeyNest email address was successfully verified via OTP.', false);
                json_response(['ok' => true, 'message' => 'Email verified successfully. You can sign in now.']);
            }

            if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
                json_response(['ok' => false, 'error' => 'Provide a valid 6-digit OTP code or verification link.'], 422);
            }
            $stmt = $pdo->prepare('SELECT token_id,user_id FROM email_verification_tokens WHERE token_hash=? AND used_at IS NULL AND expires_at>UTC_TIMESTAMP() LIMIT 1');
            $stmt->execute([hash('sha256', $token)]);
            $row = $stmt->fetch();
            if (!$row) {
                json_response(['ok' => false, 'error' => 'This verification link is invalid or expired.'], 422);
            }
            $pdo->beginTransaction();
            $pdo->prepare('UPDATE email_verification_tokens SET used_at=UTC_TIMESTAMP() WHERE token_id=?')->execute([$row['token_id']]);
            $pdo->prepare('UPDATE email_otp_codes SET used_at=UTC_TIMESTAMP() WHERE user_id=? AND purpose=? AND used_at IS NULL')->execute([$row['user_id'], 'register_verify']);
            $pdo->prepare('UPDATE users SET email_verified_at=COALESCE(email_verified_at,UTC_TIMESTAMP()) WHERE user_id=?')->execute([$row['user_id']]);
            $pdo->commit();
            event_log((int)$row['user_id'], 'email_verified', ['method' => 'link']);
            notify_user((int)$row['user_id'], 'info', 'Email address verified', 'Your KeyNest email address was verified via link.', false);
            json_response(['ok' => true, 'message' => 'Email verified. You can sign in now.']);
        }

        case 'resend-verification': {
            $email = mb_strtolower(trim((string)($data['email'] ?? '')), 'UTF-8');
            $ip = (string)($_SERVER['REMOTE_ADDR'] ?? 'unknown');
            $limited = check_rate_limit('verification-resend-email', $email . '|' . $ip) || check_rate_limit('verification-resend-ip', $ip);
            $result = ['ok' => true, 'message' => 'If this account needs verification, a fresh 6-digit code has been sent.'];
            if ($limited || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
                json_response($result);
            }
            record_rate_failure('verification-resend-email', $email . '|' . $ip, 5, 900);
            record_rate_failure('verification-resend-ip', $ip, 30, 900);

            $stmt = db()->prepare('SELECT user_id,email,email_verified_at FROM users WHERE email_normalized=? AND account_status=? LIMIT 1');
            $stmt->execute([$email, 'active']);
            $row = $stmt->fetch();
            if ($row && !$row['email_verified_at']) {
                $pdo = db();
                $pdo->beginTransaction();
                $pdo->prepare('UPDATE email_verification_tokens SET used_at=UTC_TIMESTAMP() WHERE user_id=? AND used_at IS NULL')->execute([$row['user_id']]);
                $token = bin2hex(random_bytes(32));
                $pdo->prepare('INSERT INTO email_verification_tokens (user_id,token_hash,expires_at) VALUES (?,?,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 30 MINUTE))')
                    ->execute([$row['user_id'], hash('sha256', $token)]);
                $pdo->commit();
                $otp = create_otp_code((int)$row['user_id'], 'register_verify', $row['email'], (int)($config['otp_ttl_minutes'] ?? 15));
                $url = $config['app_url'] . '/verify.html#token=' . rawurlencode($token);

                if (Mailer::isSmtpConfigured($config)) {
                    $sent = Mailer::sendOtp($config, $row['email'], 'Your KeyNest verification code: ' . $otp, 'Verify your KeyNest account', $otp, 'Enter this fresh 6-digit verification code to verify your email address.', $url, 'Verify Email Address', (int)($config['otp_ttl_minutes'] ?? 15));
                    if (!$sent) {
                        $smtpErr = Mailer::getLastError();
                        if (user_can_show_dev_tokens($config)) {
                            $result['message'] = 'SMTP delivery failed (' . ($smtpErr ?: 'see storage/keynest_error.log') . '). Use this local development OTP.';
                            $result['development_otp'] = $otp;
                            $result['development_verification_link'] = $url;
                        } else {
                            json_response(['ok' => false, 'code' => 'email_delivery_failed', 'error' => is_dev_debug() ? ('SMTP delivery failed: ' . $smtpErr) : 'KeyNest could not send the verification email. Check SMTP settings.'], 503);
                        }
                    }
                } elseif (user_can_show_dev_tokens($config)) {
                    $result['message'] = 'Use this local development OTP code or link to verify your account.';
                    $result['development_otp'] = $otp;
                    $result['development_verification_link'] = $url;
                }
                event_log((int)$row['user_id'], 'verification_link_resent');
            }
            json_response($result);
        }

        case 'login': {
            $email = mb_strtolower(trim((string)($data['email'] ?? '')), 'UTF-8');
            $password = (string)($data['password'] ?? '');
            $deviceLabel = (string)($data['device_label'] ?? 'Browser');
            $remoteIp = (string)($_SERVER['REMOTE_ADDR'] ?? 'unknown');
            $throttleKey = $email . '|' . $remoteIp;

            if (check_rate_limit('login', $throttleKey)) {
                json_response(['ok' => false, 'error' => 'Too many sign-in attempts. Wait 15 minutes and try again.'], 429);
            }

            $stmt = db()->prepare('SELECT user_id,full_name,email,role,auth_password_hash,email_verified_at,account_status,totp_enabled,face_auth_enabled,security_alerts_email,auto_lock_minutes FROM users WHERE email_normalized=? LIMIT 1');
            $stmt->execute([$email]);
            $row = $stmt->fetch();

            if (!$row || !password_verify($password, $row['auth_password_hash'])) {
                $lockedNow = record_rate_failure('login', $throttleKey, 8, 900);
                event_log($row ? (int)$row['user_id'] : null, 'login_failed', ['ip' => client_ip_prefix()]);
                if ($row && $lockedNow) {
                    notify_user(
                        (int)$row['user_id'],
                        'critical',
                        'Multiple failed login attempts',
                        'Repeated failed sign-in attempts triggered a temporary 15-minute rate limit on your account.',
                        true,
                        ['IP Network' => client_ip_prefix() ?: 'Unknown', 'Time (UTC)' => gmdate('Y-m-d H:i:s') . ' UTC']
                    );
                }
                json_response(['ok' => false, 'error' => 'Email or account password is incorrect.'], 401);
            }

            if (!$row['email_verified_at']) {
                json_response(['ok' => false, 'code' => 'unverified_email', 'email' => $row['email'], 'error' => 'Please verify your email address with the 6-digit code before signing in.'], 403);
            }
            if ($row['account_status'] !== 'active') {
                json_response(['ok' => false, 'error' => 'This account has been suspended. Contact an administrator.'], 403);
            }

            clear_rate_limit('login', $throttleKey);
            if (password_needs_rehash($row['auth_password_hash'], auth_password_algorithm())) {
                db()->prepare('UPDATE users SET auth_password_hash=? WHERE user_id=?')->execute([password_hash($password, auth_password_algorithm()), $row['user_id']]);
            }

            $userId = (int)$row['user_id'];
            if (!empty($row['totp_enabled']) && !has_valid_trusted_device($userId)) {
                session_regenerate_id(true);
                $_SESSION = [
                    'pending_2fa' => [
                        'user_id' => $userId,
                        'expires' => time() + 300,
                        'device_label' => substr($deviceLabel, 0, 120),
                    ],
                    'csrf' => bin2hex(random_bytes(32)),
                ];
                json_response([
                    'ok' => true,
                    'requires_2fa' => true,
                    'face_available' => !empty($row['face_auth_enabled']),
                    'csrf' => $_SESSION['csrf'],
                ]);
            }

            json_response(complete_user_login($row, $deviceLabel, 'password', false));
        }

        case 'login-2fa': {
            $pending = $_SESSION['pending_2fa'] ?? null;
            if (!is_array($pending) || empty($pending['user_id']) || (int)($pending['expires'] ?? 0) < time()) {
                unset($_SESSION['pending_2fa']);
                json_response(['ok' => false, 'error' => 'Two-factor challenge expired. Sign in again.'], 401);
            }
            $userId = (int)$pending['user_id'];
            $remoteIp = (string)($_SERVER['REMOTE_ADDR'] ?? 'unknown');
            $throttleKey = $userId . '|' . $remoteIp;
            if (check_rate_limit('login-2fa', $throttleKey)) {
                json_response(['ok' => false, 'error' => 'Too many 2FA attempts. Wait 15 minutes and try again.'], 429);
            }

            $code = trim((string)($data['code'] ?? ''));
            $trustDevice = !empty($data['trust_device']);
            $stmt = db()->prepare('SELECT user_id,full_name,email,role,account_status,totp_enabled,totp_secret_enc,totp_secret_nonce,face_auth_enabled,security_alerts_email,auto_lock_minutes FROM users WHERE user_id=? LIMIT 1');
            $stmt->execute([$userId]);
            $row = $stmt->fetch();
            if (!$row || $row['account_status'] !== 'active' || empty($row['totp_enabled'])) {
                unset($_SESSION['pending_2fa']);
                json_response(['ok' => false, 'error' => 'Invalid 2FA state.'], 401);
            }

            $verified = false;
            $usedBackup = false;
            $secret = Biometrics::decryptForUser(app_secret(), $userId, 'keynest-totp', (string)$row['totp_secret_enc'], (string)$row['totp_secret_nonce']);
            if ($secret !== null && Totp::verifyCode($secret, $code, 1)) {
                $verified = true;
            } else {
                $cleanBackup = strtoupper(preg_replace('/[^A-Za-z0-9]/', '', $code));
                if (strlen($cleanBackup) === 8) {
                    $formatted = substr($cleanBackup, 0, 4) . '-' . substr($cleanBackup, 4, 4);
                    $hash = hash('sha256', $userId . '|' . $formatted);
                    $bStmt = db()->prepare('SELECT backup_id FROM user_2fa_backup_codes WHERE user_id=? AND code_hash=? AND used_at IS NULL LIMIT 1');
                    $bStmt->execute([$userId, $hash]);
                    $bRow = $bStmt->fetch();
                    if ($bRow) {
                        db()->prepare('UPDATE user_2fa_backup_codes SET used_at=UTC_TIMESTAMP() WHERE backup_id=?')->execute([$bRow['backup_id']]);
                        $verified = true;
                        $usedBackup = true;
                    }
                }
            }

            if (!$verified) {
                record_rate_failure('login-2fa', $throttleKey, 8, 900);
                event_log($userId, '2fa_failed');
                json_response(['ok' => false, 'error' => 'Invalid authenticator or backup code.'], 401);
            }

            clear_rate_limit('login-2fa', $throttleKey);
            $deviceLabel = (string)($pending['device_label'] ?? 'Browser');
            unset($_SESSION['pending_2fa']);
            if ($usedBackup) {
                event_log($userId, '2fa_backup_code_used');
                notify_user($userId, 'warning', '2FA backup code used', 'A single-use 2FA backup code was used to sign in to your account.', true);
            }
            json_response(complete_user_login($row, $deviceLabel, '2fa', $trustDevice));
        }

        case 'login-face': {
            $email = mb_strtolower(trim((string)($data['email'] ?? '')), 'UTF-8');
            $descriptor = Biometrics::normalizeDescriptor($data['descriptor'] ?? null);
            $livenessPassed = !empty($data['liveness_passed']);
            $deviceLabel = (string)($data['device_label'] ?? 'Browser');
            $remoteIp = (string)($_SERVER['REMOTE_ADDR'] ?? 'unknown');

            if (!$livenessPassed || $descriptor === null) {
                json_response(['ok' => false, 'error' => 'Face liveness check or biometric sample was invalid. Use password sign-in instead.'], 422);
            }

            $pending = $_SESSION['pending_2fa'] ?? null;
            $isPending2fa = is_array($pending) && !empty($pending['user_id']) && (int)($pending['expires'] ?? 0) >= time();

            if ($isPending2fa) {
                $stmt = db()->prepare('SELECT user_id,full_name,email,role,email_verified_at,account_status,totp_enabled,face_auth_enabled,security_alerts_email,auto_lock_minutes FROM users WHERE user_id=? LIMIT 1');
                $stmt->execute([(int)$pending['user_id']]);
            } else {
                if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
                    json_response(['ok' => false, 'error' => 'Enter your account email address first.'], 422);
                }
                $stmt = db()->prepare('SELECT user_id,full_name,email,role,email_verified_at,account_status,totp_enabled,face_auth_enabled,security_alerts_email,auto_lock_minutes FROM users WHERE email_normalized=? LIMIT 1');
                $stmt->execute([$email]);
            }
            $row = $stmt->fetch();
            if (!$row || !$row['email_verified_at'] || $row['account_status'] !== 'active' || empty($row['face_auth_enabled'])) {
                json_response(['ok' => false, 'error' => 'Face authentication is not enabled for this account. Sign in with your Account password.'], 401);
            }

            $userId = (int)$row['user_id'];
            $throttleKey = $userId . '|' . $remoteIp;
            if (check_rate_limit('face-login', $throttleKey)) {
                json_response(['ok' => false, 'error' => 'Face login temporarily locked after repeated mismatches. Use your Account password.'], 429);
            }

            $tplStmt = db()->prepare('SELECT template_ciphertext,template_nonce FROM face_templates WHERE user_id=? LIMIT 1');
            $tplStmt->execute([$userId]);
            $tpl = $tplStmt->fetch();
            if (!$tpl) {
                json_response(['ok' => false, 'error' => 'No face profile found. Sign in with your password.'], 401);
            }

            $json = Biometrics::decryptForUser(app_secret(), $userId, 'keynest-face', (string)$tpl['template_ciphertext'], (string)$tpl['template_nonce']);
            $storedVec = $json !== null ? json_decode($json, true) : null;
            if (!is_array($storedVec)) {
                json_response(['ok' => false, 'error' => 'Biometric template unreadable. Sign in with password and re-enroll.'], 500);
            }

            $match = Biometrics::compareDescriptors($storedVec, $descriptor);
            if (!$match['matched']) {
                record_rate_failure('face-login', $throttleKey, 5, 900);
                event_log($userId, 'face_login_failed', ['similarity' => $match['similarity']]);
                json_response(['ok' => false, 'error' => 'Face did not match closely enough. Adjust lighting or use your Account password.'], 401);
            }

            clear_rate_limit('face-login', $throttleKey);
            db()->prepare('UPDATE face_templates SET last_verified_at=UTC_TIMESTAMP() WHERE user_id=?')->execute([$userId]);
            unset($_SESSION['pending_2fa']);
            json_response(complete_user_login($row, $deviceLabel, 'face', false));
        }

        case 'logout': {
            $user = current_user(false);
            if ($user) {
                event_log((int)$user['user_id'], 'logout');
            }
            logout_session();
            json_response(['ok' => true]);
        }

        case 'me': {
            $user = current_user(false);
            $unread = 0;
            if ($user) {
                $nStmt = db()->prepare('SELECT COUNT(*) FROM security_notifications WHERE user_id=? AND is_read=0');
                $nStmt->execute([(int)$user['user_id']]);
                $unread = (int)$nStmt->fetchColumn();
            }
            json_response([
                'ok' => true,
                'user' => $user ? [
                    'id' => (int)$user['user_id'],
                    'name' => $user['full_name'],
                    'email' => $user['email'],
                    'role' => $user['role'],
                    'totp_enabled' => !empty($user['totp_enabled']),
                    'face_auth_enabled' => !empty($user['face_auth_enabled']),
                    'security_alerts_email' => !empty($user['security_alerts_email']),
                    'auto_lock_minutes' => (int)($user['auto_lock_minutes'] ?? 5),
                    'last_login_at' => $user['last_login_at'],
                    'unread_notifications' => $unread,
                ] : null,
                'csrf' => csrf_token(),
            ]);
        }

        case 'forgot-account-password': {
            $email = mb_strtolower(trim((string)($data['email'] ?? '')), 'UTF-8');
            $ip = (string)($_SERVER['REMOTE_ADDR'] ?? 'unknown');
            $limited = check_rate_limit('password-reset-email', $email . '|' . $ip) || check_rate_limit('password-reset-ip', $ip);
            $result = ['ok' => true, 'message' => 'If this address belongs to an account, a 6-digit reset code and link have been sent.'];
            if ($limited || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
                json_response($result);
            }
            record_rate_failure('password-reset-email', $email . '|' . $ip, 5, 900);
            record_rate_failure('password-reset-ip', $ip, 20, 900);

            $stmt = db()->prepare('SELECT user_id,email FROM users WHERE email_normalized=? LIMIT 1');
            $stmt->execute([$email]);
            $row = $stmt->fetch();
            if ($row) {
                $token = bin2hex(random_bytes(32));
                db()->prepare('UPDATE account_reset_tokens SET used_at=UTC_TIMESTAMP() WHERE user_id=? AND used_at IS NULL')->execute([$row['user_id']]);
                db()->prepare('INSERT INTO account_reset_tokens (user_id,token_hash,expires_at) VALUES (?,?,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 30 MINUTE))')
                    ->execute([$row['user_id'], hash('sha256', $token)]);
                $otp = create_otp_code((int)$row['user_id'], 'password_reset', $row['email'], (int)($config['otp_ttl_minutes'] ?? 15));
                $url = $config['app_url'] . '/reset.html#token=' . rawurlencode($token);

                if (Mailer::isSmtpConfigured($config)) {
                    $sent = Mailer::sendOtp($config, $row['email'], 'KeyNest password reset code: ' . $otp, 'Reset your KeyNest account password', $otp, 'Use this 6-digit code to reset your Account password. Remember: your vault Master Password cannot be reset here.', $url, 'Reset Account Password', (int)($config['otp_ttl_minutes'] ?? 15));
                    if (!$sent) {
                        $smtpErr = Mailer::getLastError();
                        if (user_can_show_dev_tokens($config)) {
                            $result['message'] = 'SMTP delivery failed (' . ($smtpErr ?: 'see storage/keynest_error.log') . '). Use this local development OTP.';
                            $result['development_otp'] = $otp;
                            $result['development_reset_link'] = $url;
                        } else {
                            json_response(['ok' => false, 'code' => 'email_delivery_failed', 'error' => is_dev_debug() ? ('SMTP delivery failed: ' . $smtpErr) : 'KeyNest could not send the reset email. Check SMTP settings.'], 503);
                        }
                    }
                } elseif (user_can_show_dev_tokens($config)) {
                    $result['development_otp'] = $otp;
                    $result['development_reset_link'] = $url;
                }
                event_log((int)$row['user_id'], 'password_reset_requested');
            }
            json_response($result);
        }

        case 'reset-account-password': {
            $token = trim((string)($data['token'] ?? ''));
            $email = mb_strtolower(trim((string)($data['email'] ?? '')), 'UTF-8');
            $otp = trim((string)($data['otp'] ?? ''));
            $password = (string)($data['password'] ?? '');
            if (strlen($password) < 12 || strlen($password) > 72) {
                json_response(['ok' => false, 'error' => 'New account password must be between 12 and 72 bytes.'], 422);
            }

            $pdo = db();
            $userId = 0;
            if ($otp !== '' && $email !== '') {
                $check = verify_otp_code('password_reset', $email, $otp);
                if (!$check['ok']) {
                    json_response(['ok' => false, 'error' => $check['error']], 422);
                }
                $userId = (int)$check['otp']['user_id'];
            } else {
                if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
                    json_response(['ok' => false, 'error' => 'Provide a valid 6-digit reset code or reset link.'], 422);
                }
                $stmt = $pdo->prepare('SELECT reset_id,user_id FROM account_reset_tokens WHERE token_hash=? AND used_at IS NULL AND expires_at>UTC_TIMESTAMP() LIMIT 1');
                $stmt->execute([hash('sha256', $token)]);
                $row = $stmt->fetch();
                if (!$row) {
                    json_response(['ok' => false, 'error' => 'This reset link is invalid or expired.'], 422);
                }
                $userId = (int)$row['user_id'];
            }

            $pdo->beginTransaction();
            $pdo->prepare('UPDATE users SET auth_password_hash=? WHERE user_id=?')->execute([password_hash($password, auth_password_algorithm()), $userId]);
            $pdo->prepare('UPDATE account_reset_tokens SET used_at=UTC_TIMESTAMP() WHERE user_id=? AND used_at IS NULL')->execute([$userId]);
            $pdo->prepare('UPDATE email_otp_codes SET used_at=UTC_TIMESTAMP() WHERE user_id=? AND purpose=? AND used_at IS NULL')->execute([$userId, 'password_reset']);
            $pdo->prepare('UPDATE user_sessions SET revoked_at=UTC_TIMESTAMP() WHERE user_id=? AND revoked_at IS NULL')->execute([$userId]);
            $pdo->commit();

            event_log($userId, 'account_password_reset');
            notify_user($userId, 'warning', 'Account password was reset', 'Your KeyNest account password was reset and all active sessions were signed out.', true, ['Time (UTC)' => gmdate('Y-m-d H:i:s') . ' UTC']);
            json_response(['ok' => true, 'message' => 'Account password changed. Your vault remains protected by its Master Password or recovery key.']);
        }

        case 'vault': {
            $user = current_user();
            if ($method === 'GET') {
                $s = db()->prepare('SELECT vault_id,kdf_algorithm,kdf_version,kdf_salt,kdf_parameters_json,aead_algorithm,wrapped_dek,wrap_nonce,vault_format_version FROM vault_settings WHERE user_id=?');
                $s->execute([$user['user_id']]);
                $vault = $s->fetch();
                if ($vault) {
                    foreach (['kdf_salt', 'wrapped_dek', 'wrap_nonce'] as $f) {
                        $vault[$f] = base64_encode($vault[$f]);
                    }
                }
                $r = db()->prepare('SELECT recovery_algorithm,recovery_salt,kdf_parameters_json,wrapped_dek,wrap_nonce FROM recovery_wraps WHERE user_id=? AND revoked_at IS NULL');
                $r->execute([$user['user_id']]);
                $recovery = $r->fetch();
                if ($recovery) {
                    foreach (['recovery_salt', 'wrapped_dek', 'wrap_nonce'] as $f) {
                        $recovery[$f] = base64_encode($recovery[$f]);
                    }
                }
                $i = db()->prepare('SELECT item_id,payload_ciphertext,nonce,payload_version,created_at,updated_at FROM vault_items WHERE user_id=? ORDER BY updated_at DESC');
                $i->execute([$user['user_id']]);
                $items = $i->fetchAll();
                foreach ($items as &$item) {
                    $item['payload_ciphertext'] = base64_encode($item['payload_ciphertext']);
                    $item['nonce'] = base64_encode($item['nonce']);
                }
                unset($item);
                json_response(['ok' => true, 'user_id' => (int)$user['user_id'], 'vault' => $vault ?: null, 'recovery' => $recovery ?: null, 'items' => $items]);
            }

            $vaultId = (string)($data['vault_id'] ?? '');
            $salt = base64_decode((string)($data['kdf_salt'] ?? ''), true);
            $wrapped = base64_decode((string)($data['wrapped_dek'] ?? ''), true);
            $nonce = base64_decode((string)($data['wrap_nonce'] ?? ''), true);
            $params = $data['kdf_parameters'] ?? null;
            if (!preg_match('/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i', $vaultId) || !$salt || strlen($salt) !== 16 || !$wrapped || strlen($wrapped) !== 48 || !$nonce || strlen($nonce) !== 12 || !is_array($params)) {
                json_response(['ok' => false, 'error' => 'Vault setup data is invalid.'], 422);
            }
            $paramsJson = json_encode(['time' => max(2, min(10, (int)($params['time'] ?? 3))), 'mem' => max(32768, min(262144, (int)($params['mem'] ?? 65536))), 'parallelism' => 1]);
            $check = db()->prepare('SELECT user_id FROM vault_settings WHERE user_id=?');
            $check->execute([$user['user_id']]);
            if ($check->fetch()) {
                json_response(['ok' => false, 'error' => 'A vault is already set up.'], 409);
            }
            db()->prepare('INSERT INTO vault_settings (vault_id,user_id,kdf_algorithm,kdf_version,kdf_salt,kdf_parameters_json,aead_algorithm,wrapped_dek,wrap_nonce,vault_format_version) VALUES (?,?,?,?,?,?,?,?,?,1)')
                ->execute([$vaultId, $user['user_id'], 'Argon2id', 1, $salt, $paramsJson, 'AES-256-GCM', $wrapped, $nonce]);
            event_log((int)$user['user_id'], 'vault_created');
            json_response(['ok' => true]);
        }

        case 'vault-rekey': {
            $user = current_user();
            $salt = base64_decode((string)($data['kdf_salt'] ?? ''), true);
            $wrapped = base64_decode((string)($data['wrapped_dek'] ?? ''), true);
            $nonce = base64_decode((string)($data['wrap_nonce'] ?? ''), true);
            $params = $data['kdf_parameters'] ?? null;
            if (!$salt || strlen($salt) !== 16 || !$wrapped || strlen($wrapped) !== 48 || !$nonce || strlen($nonce) !== 12 || !is_array($params)) {
                json_response(['ok' => false, 'error' => 'Invalid vault key update payload.'], 422);
            }
            $paramsJson = json_encode(['time' => max(2, min(10, (int)($params['time'] ?? 3))), 'mem' => max(32768, min(262144, (int)($params['mem'] ?? 65536))), 'parallelism' => 1]);
            $stmt = db()->prepare('UPDATE vault_settings SET kdf_salt=?, kdf_parameters_json=?, wrapped_dek=?, wrap_nonce=? WHERE user_id=?');
            $stmt->execute([$salt, $paramsJson, $wrapped, $nonce, $user['user_id']]);
            if ($stmt->rowCount() === 0) {
                json_response(['ok' => false, 'error' => 'Vault not found.'], 404);
            }
            event_log((int)$user['user_id'], 'master_password_changed');
            notify_user((int)$user['user_id'], 'warning', 'Master Password updated', 'Your vault encryption key was re-wrapped with a new Master Password.', true);
            json_response(['ok' => true, 'message' => 'Master Password updated successfully.']);
        }

        case 'item-save': {
            $user = current_user();
            $id = strtolower((string)($data['item_id'] ?? ''));
            $cipher = base64_decode((string)($data['ciphertext'] ?? ''), true);
            $nonce = base64_decode((string)($data['nonce'] ?? ''), true);
            if (!preg_match('/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/', $id) || !$cipher || strlen($cipher) > 1048576 || !$nonce || strlen($nonce) !== 12) {
                json_response(['ok' => false, 'error' => 'Encrypted item data is invalid.'], 422);
            }
            $q = db()->prepare('INSERT INTO vault_items (item_id,user_id,payload_ciphertext,nonce,payload_version) VALUES (?,?,?,?,1) ON DUPLICATE KEY UPDATE payload_ciphertext=IF(user_id=VALUES(user_id),VALUES(payload_ciphertext),payload_ciphertext),nonce=IF(user_id=VALUES(user_id),VALUES(nonce),nonce),updated_at=IF(user_id=VALUES(user_id),UTC_TIMESTAMP(),updated_at)');
            $q->execute([$id, $user['user_id'], $cipher, $nonce]);
            $owner = db()->prepare('SELECT user_id FROM vault_items WHERE item_id=?');
            $owner->execute([$id]);
            if ((int)$owner->fetchColumn() !== (int)$user['user_id']) {
                json_response(['ok' => false, 'error' => 'Not found.'], 404);
            }
            json_response(['ok' => true]);
        }

        case 'item-delete': {
            $user = current_user();
            $id = strtolower((string)($data['item_id'] ?? ''));
            if (!preg_match('/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/', $id)) {
                json_response(['ok' => false, 'error' => 'Invalid item.'], 422);
            }
            db()->prepare('DELETE FROM vault_items WHERE item_id=? AND user_id=?')->execute([$id, $user['user_id']]);
            json_response(['ok' => true]);
        }

        case 'recovery-save': {
            $user = current_user();
            $salt = base64_decode((string)($data['salt'] ?? ''), true);
            $wrapped = base64_decode((string)($data['wrapped_dek'] ?? ''), true);
            $nonce = base64_decode((string)($data['nonce'] ?? ''), true);
            if (!$salt || strlen($salt) !== 16 || !$wrapped || strlen($wrapped) !== 48 || !$nonce || strlen($nonce) !== 12) {
                json_response(['ok' => false, 'error' => 'Recovery setup data is invalid.'], 422);
            }
            $params = json_encode(['time' => 3, 'mem' => 65536, 'parallelism' => 1]);
            db()->prepare('INSERT INTO recovery_wraps (user_id,recovery_algorithm,recovery_salt,kdf_parameters_json,wrapped_dek,wrap_nonce) VALUES (?,?,?,?,?,?) ON DUPLICATE KEY UPDATE recovery_algorithm=VALUES(recovery_algorithm),recovery_salt=VALUES(recovery_salt),kdf_parameters_json=VALUES(kdf_parameters_json),wrapped_dek=VALUES(wrapped_dek),wrap_nonce=VALUES(wrap_nonce),revoked_at=NULL')
                ->execute([$user['user_id'], 'Argon2id', $salt, $params, $wrapped, $nonce]);
            event_log((int)$user['user_id'], 'recovery_key_saved');
            json_response(['ok' => true]);
        }

        case 'recovery-revoke': {
            $user = current_user();
            db()->prepare('UPDATE recovery_wraps SET revoked_at=UTC_TIMESTAMP() WHERE user_id=?')->execute([$user['user_id']]);
            event_log((int)$user['user_id'], 'recovery_key_revoked');
            json_response(['ok' => true]);
        }

        case '2fa-setup': {
            $user = current_user();
            $password = (string)($data['password'] ?? '');
            $uStmt = db()->prepare('SELECT auth_password_hash,totp_enabled FROM users WHERE user_id=? LIMIT 1');
            $uStmt->execute([$user['user_id']]);
            $u = $uStmt->fetch();
            if (!$u || !password_verify($password, $u['auth_password_hash'])) {
                json_response(['ok' => false, 'error' => 'Current Account password is incorrect.'], 403);
            }
            $secret = Totp::generateSecret(20);
            $_SESSION['pending_totp'] = ['secret' => $secret, 'expires' => time() + 600];
            $uri = Totp::getProvisioningUri('KeyNest', $user['email'], $secret);
            json_response(['ok' => true, 'secret' => $secret, 'otpauth_uri' => $uri]);
        }

        case '2fa-enable': {
            $user = current_user();
            $pending = $_SESSION['pending_totp'] ?? null;
            if (!is_array($pending) || empty($pending['secret']) || (int)($pending['expires'] ?? 0) < time()) {
                json_response(['ok' => false, 'error' => '2FA setup session expired. Start setup again.'], 422);
            }
            $code = trim((string)($data['code'] ?? ''));
            if (!Totp::verifyCode($pending['secret'], $code, 1)) {
                json_response(['ok' => false, 'error' => 'The 6-digit authenticator code did not match.'], 422);
            }
            $userId = (int)$user['user_id'];
            $enc = Biometrics::encryptForUser(app_secret(), $userId, 'keynest-totp', $pending['secret']);
            $backupCodes = Totp::generateBackupCodes(8);

            $pdo = db();
            $pdo->beginTransaction();
            $pdo->prepare('UPDATE users SET totp_enabled=1, totp_secret_enc=?, totp_secret_nonce=? WHERE user_id=?')
                ->execute([$enc['ciphertext'], $enc['nonce'], $userId]);
            $pdo->prepare('DELETE FROM user_2fa_backup_codes WHERE user_id=?')->execute([$userId]);
            $ins = $pdo->prepare('INSERT INTO user_2fa_backup_codes (user_id,code_hash) VALUES (?,?)');
            foreach ($backupCodes as $bc) {
                $ins->execute([$userId, hash('sha256', $userId . '|' . $bc)]);
            }
            $pdo->commit();
            unset($_SESSION['pending_totp']);

            event_log($userId, '2fa_enabled');
            notify_user($userId, 'info', 'Two-Factor Authentication enabled', 'Authenticator app 2FA is now active on your KeyNest account.', true);
            json_response(['ok' => true, 'backup_codes' => $backupCodes]);
        }

        case '2fa-disable': {
            $user = current_user();
            $userId = (int)$user['user_id'];
            $password = (string)($data['password'] ?? '');
            $code = trim((string)($data['code'] ?? ''));
            $uStmt = db()->prepare('SELECT auth_password_hash,totp_enabled,totp_secret_enc,totp_secret_nonce FROM users WHERE user_id=? LIMIT 1');
            $uStmt->execute([$userId]);
            $u = $uStmt->fetch();
            if (!$u || !password_verify($password, $u['auth_password_hash'])) {
                json_response(['ok' => false, 'error' => 'Current Account password is incorrect.'], 403);
            }
            if (!empty($u['totp_enabled'])) {
                $secret = Biometrics::decryptForUser(app_secret(), $userId, 'keynest-totp', (string)$u['totp_secret_enc'], (string)$u['totp_secret_nonce']);
                if ($secret === null || !Totp::verifyCode($secret, $code, 1)) {
                    json_response(['ok' => false, 'error' => 'Enter a valid 6-digit authenticator code to disable 2FA.'], 422);
                }
            }
            $pdo = db();
            $pdo->beginTransaction();
            $pdo->prepare('UPDATE users SET totp_enabled=0, totp_secret_enc=NULL, totp_secret_nonce=NULL WHERE user_id=?')->execute([$userId]);
            $pdo->prepare('DELETE FROM user_2fa_backup_codes WHERE user_id=?')->execute([$userId]);
            $pdo->commit();

            event_log($userId, '2fa_disabled');
            notify_user($userId, 'warning', 'Two-Factor Authentication disabled', 'Authenticator app 2FA was removed from your KeyNest account.', true);
            json_response(['ok' => true]);
        }

        case '2fa-backup-regenerate': {
            $user = current_user();
            $userId = (int)$user['user_id'];
            $password = (string)($data['password'] ?? '');
            $uStmt = db()->prepare('SELECT auth_password_hash,totp_enabled FROM users WHERE user_id=? LIMIT 1');
            $uStmt->execute([$userId]);
            $u = $uStmt->fetch();
            if (!$u || empty($u['totp_enabled']) || !password_verify($password, $u['auth_password_hash'])) {
                json_response(['ok' => false, 'error' => 'Verify your Account password and ensure 2FA is active.'], 403);
            }
            $backupCodes = Totp::generateBackupCodes(8);
            $pdo = db();
            $pdo->beginTransaction();
            $pdo->prepare('DELETE FROM user_2fa_backup_codes WHERE user_id=?')->execute([$userId]);
            $ins = $pdo->prepare('INSERT INTO user_2fa_backup_codes (user_id,code_hash) VALUES (?,?)');
            foreach ($backupCodes as $bc) {
                $ins->execute([$userId, hash('sha256', $userId . '|' . $bc)]);
            }
            $pdo->commit();
            event_log($userId, '2fa_backup_codes_regenerated');
            json_response(['ok' => true, 'backup_codes' => $backupCodes]);
        }

        case 'face-status': {
            $user = current_user();
            $stmt = db()->prepare('SELECT consent_given_at,device_hint,last_verified_at,created_at,updated_at FROM face_templates WHERE user_id=? LIMIT 1');
            $stmt->execute([$user['user_id']]);
            $row = $stmt->fetch();
            json_response(['ok' => true, 'enrolled' => (bool)$row, 'details' => $row ?: null]);
        }

        case 'face-enroll': {
            $user = current_user();
            $userId = (int)$user['user_id'];
            $password = (string)($data['password'] ?? '');
            $consent = !empty($data['consent']);
            $livenessPassed = !empty($data['liveness_passed']);
            $descriptor = Biometrics::normalizeDescriptor($data['descriptor'] ?? null);
            $deviceHint = substr(trim((string)($data['device_hint'] ?? 'Browser camera')), 0, 120);

            if (!$consent) {
                json_response(['ok' => false, 'error' => 'Explicit biometric consent is required to store an encrypted face template.'], 422);
            }
            if (!$livenessPassed || $descriptor === null) {
                json_response(['ok' => false, 'error' => 'Liveness verification or face descriptor failed. Keep face centered and retry.'], 422);
            }
            $uStmt = db()->prepare('SELECT auth_password_hash FROM users WHERE user_id=? LIMIT 1');
            $uStmt->execute([$userId]);
            $u = $uStmt->fetch();
            if (!$u || !password_verify($password, $u['auth_password_hash'])) {
                json_response(['ok' => false, 'error' => 'Current Account password is incorrect.'], 403);
            }

            $enc = Biometrics::encryptForUser(app_secret(), $userId, 'keynest-face', json_encode($descriptor));
            $pdo = db();
            $pdo->beginTransaction();
            $pdo->prepare('INSERT INTO face_templates (user_id,template_ciphertext,template_nonce,template_version,consent_given_at,device_hint) VALUES (?,?,?,1,UTC_TIMESTAMP(),?) ON DUPLICATE KEY UPDATE template_ciphertext=VALUES(template_ciphertext),template_nonce=VALUES(template_nonce),consent_given_at=UTC_TIMESTAMP(),device_hint=VALUES(device_hint)')
                ->execute([$userId, $enc['ciphertext'], $enc['nonce'], $deviceHint]);
            $pdo->prepare('UPDATE users SET face_auth_enabled=1 WHERE user_id=?')->execute([$userId]);
            $pdo->commit();

            event_log($userId, 'face_auth_enrolled', ['device' => $deviceHint]);
            notify_user($userId, 'info', 'Face authentication enrolled', 'An encrypted facial biometric template was enrolled on your KeyNest account.', true);
            json_response(['ok' => true, 'message' => 'Face authentication enrolled securely.']);
        }

        case 'face-verify-stepup': {
            $user = current_user();
            $userId = (int)$user['user_id'];
            $livenessPassed = !empty($data['liveness_passed']);
            $descriptor = Biometrics::normalizeDescriptor($data['descriptor'] ?? null);
            if (!$livenessPassed || $descriptor === null) {
                json_response(['ok' => false, 'error' => 'Liveness check failed.'], 422);
            }
            $tplStmt = db()->prepare('SELECT template_ciphertext,template_nonce FROM face_templates WHERE user_id=? LIMIT 1');
            $tplStmt->execute([$userId]);
            $tpl = $tplStmt->fetch();
            if (!$tpl) {
                json_response(['ok' => false, 'error' => 'Face authentication is not enrolled.'], 404);
            }
            $json = Biometrics::decryptForUser(app_secret(), $userId, 'keynest-face', (string)$tpl['template_ciphertext'], (string)$tpl['template_nonce']);
            $storedVec = $json !== null ? json_decode($json, true) : null;
            $match = is_array($storedVec) ? Biometrics::compareDescriptors($storedVec, $descriptor) : ['matched' => false, 'similarity' => 0.0];
            if (!$match['matched']) {
                event_log($userId, 'face_stepup_failed', ['similarity' => $match['similarity']]);
                json_response(['ok' => false, 'error' => 'Face verification did not match.'], 401);
            }
            db()->prepare('UPDATE face_templates SET last_verified_at=UTC_TIMESTAMP() WHERE user_id=?')->execute([$userId]);
            $_SESSION['face_stepup_until'] = time() + 300;
            event_log($userId, 'face_stepup_succeeded', ['similarity' => $match['similarity']]);
            json_response(['ok' => true, 'similarity' => $match['similarity']]);
        }

        case 'face-remove': {
            $user = current_user();
            $userId = (int)$user['user_id'];
            $password = (string)($data['password'] ?? '');
            $uStmt = db()->prepare('SELECT auth_password_hash FROM users WHERE user_id=? LIMIT 1');
            $uStmt->execute([$userId]);
            $u = $uStmt->fetch();
            if (!$u || !password_verify($password, $u['auth_password_hash'])) {
                json_response(['ok' => false, 'error' => 'Current Account password is incorrect.'], 403);
            }
            $pdo = db();
            $pdo->beginTransaction();
            $pdo->prepare('DELETE FROM face_templates WHERE user_id=?')->execute([$userId]);
            $pdo->prepare('UPDATE users SET face_auth_enabled=0 WHERE user_id=?')->execute([$userId]);
            $pdo->commit();
            event_log($userId, 'face_auth_removed');
            notify_user($userId, 'warning', 'Face authentication removed', 'Your stored facial biometric template was deleted.', true);
            json_response(['ok' => true]);
        }

        case 'sessions': {
            $user = current_user();
            $stmt = db()->prepare('SELECT session_row_id,device_label,user_agent_summary,ip_prefix,created_at,last_active_at,expires_at,session_token_hash FROM user_sessions WHERE user_id=? AND revoked_at IS NULL AND expires_at>UTC_TIMESTAMP() ORDER BY last_active_at DESC');
            $stmt->execute([$user['user_id']]);
            $rows = $stmt->fetchAll();
            $current = hash('sha256', session_id());
            foreach ($rows as &$row) {
                $row['current'] = hash_equals($current, $row['session_token_hash']);
                $ua = parse_user_agent($row['user_agent_summary']);
                $row['browser_name'] = $ua['browser'];
                $row['os_name'] = $ua['os'];
                unset($row['session_token_hash']);
            }
            unset($row);
            json_response(['ok' => true, 'sessions' => $rows]);
        }

        case 'session-revoke': {
            $user = current_user();
            $id = (int)($data['session_id'] ?? 0);
            $stmt = db()->prepare('SELECT session_token_hash FROM user_sessions WHERE session_row_id=? AND user_id=? LIMIT 1');
            $stmt->execute([$id, $user['user_id']]);
            $targetHash = (string)($stmt->fetchColumn() ?: '');
            if ($targetHash === '') {
                json_response(['ok' => false, 'error' => 'Session not found.'], 404);
            }
            db()->prepare('UPDATE user_sessions SET revoked_at=UTC_TIMESTAMP() WHERE session_row_id=? AND user_id=?')->execute([$id, $user['user_id']]);
            if (hash_equals(hash('sha256', session_id()), $targetHash)) {
                logout_session();
            }
            event_log((int)$user['user_id'], 'session_revoked', ['session_row_id' => $id]);
            json_response(['ok' => true]);
        }

        case 'sessions-revoke-others': {
            $user = current_user();
            $currentHash = hash('sha256', session_id());
            $stmt = db()->prepare('UPDATE user_sessions SET revoked_at=UTC_TIMESTAMP() WHERE user_id=? AND session_token_hash<>? AND revoked_at IS NULL');
            $stmt->execute([$user['user_id'], $currentHash]);
            event_log((int)$user['user_id'], 'other_sessions_revoked', ['count' => $stmt->rowCount()]);
            json_response(['ok' => true, 'revoked' => $stmt->rowCount()]);
        }

        case 'trusted-devices': {
            $user = current_user();
            $stmt = db()->prepare('SELECT device_id,token_hash,device_label,browser_summary,ip_prefix,trusted_until,last_used_at,created_at FROM trusted_devices WHERE user_id=? AND revoked_at IS NULL AND trusted_until>UTC_TIMESTAMP() ORDER BY last_used_at DESC');
            $stmt->execute([$user['user_id']]);
            $rows = $stmt->fetchAll();
            $cookieRaw = $_COOKIE[trusted_device_cookie_name()] ?? '';
            $currentHash = is_string($cookieRaw) && $cookieRaw !== '' ? hash('sha256', $cookieRaw) : '';
            foreach ($rows as &$r) {
                $r['current'] = $currentHash !== '' && hash_equals($currentHash, $r['token_hash']);
                unset($r['token_hash']);
            }
            unset($r);
            json_response(['ok' => true, 'devices' => $rows, 'current_trusted' => has_valid_trusted_device((int)$user['user_id'])]);
        }

        case 'trusted-device-trust-current': {
            $user = current_user();
            $label = substr(trim((string)($data['device_label'] ?? 'Browser')), 0, 120);
            $ua = substr((string)($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 255);
            if (!has_valid_trusted_device((int)$user['user_id'])) {
                issue_trusted_device((int)$user['user_id'], $label, $ua);
                event_log((int)$user['user_id'], 'trusted_device_added', ['label' => $label]);
            }
            json_response(['ok' => true]);
        }

        case 'trusted-device-revoke': {
            $user = current_user();
            $id = (int)($data['device_id'] ?? 0);
            $stmt = db()->prepare('UPDATE trusted_devices SET revoked_at=UTC_TIMESTAMP() WHERE device_id=? AND user_id=?');
            $stmt->execute([$id, $user['user_id']]);
            event_log((int)$user['user_id'], 'trusted_device_revoked', ['device_id' => $id]);
            json_response(['ok' => true]);
        }

        case 'events': {
            $user = current_user();
            $stmt = db()->prepare('SELECT event_type,created_at,ip_prefix,device_summary,metadata_json FROM security_events WHERE user_id=? ORDER BY created_at DESC LIMIT 100');
            $stmt->execute([$user['user_id']]);
            $rows = $stmt->fetchAll();
            foreach ($rows as &$r) {
                $ua = parse_user_agent($r['device_summary']);
                $r['browser_name'] = $ua['browser'];
                $r['os_name'] = $ua['os'];
            }
            unset($r);
            json_response(['ok' => true, 'events' => $rows]);
        }

        case 'notifications': {
            $user = current_user();
            $stmt = db()->prepare('SELECT notification_id,severity,title,message,is_read,created_at FROM security_notifications WHERE user_id=? ORDER BY created_at DESC LIMIT 50');
            $stmt->execute([$user['user_id']]);
            $rows = $stmt->fetchAll();
            $unread = 0;
            foreach ($rows as $r) {
                if (empty($r['is_read'])) {
                    $unread++;
                }
            }
            json_response(['ok' => true, 'notifications' => $rows, 'unread' => $unread]);
        }

        case 'notifications-read': {
            $user = current_user();
            db()->prepare('UPDATE security_notifications SET is_read=1 WHERE user_id=? AND is_read=0')->execute([$user['user_id']]);
            json_response(['ok' => true]);
        }

        case 'profile': {
            $user = current_user();
            if ($method === 'GET') {
                $bcStmt = db()->prepare('SELECT COUNT(*) FROM user_2fa_backup_codes WHERE user_id=? AND used_at IS NULL');
                $bcStmt->execute([$user['user_id']]);
                json_response([
                    'ok' => true,
                    'profile' => [
                        'full_name' => $user['full_name'],
                        'email' => $user['email'],
                        'totp_enabled' => !empty($user['totp_enabled']),
                        'backup_codes_remaining' => (int)$bcStmt->fetchColumn(),
                        'face_auth_enabled' => !empty($user['face_auth_enabled']),
                        'security_alerts_email' => !empty($user['security_alerts_email']),
                        'auto_lock_minutes' => (int)($user['auto_lock_minutes'] ?? 5),
                    ],
                ]);
            }
            $name = trim((string)($data['full_name'] ?? ''));
            $alertsEmail = isset($data['security_alerts_email']) ? (!empty($data['security_alerts_email']) ? 1 : 0) : (int)$user['security_alerts_email'];
            $autoLock = isset($data['auto_lock_minutes']) ? max(1, min(60, (int)$data['auto_lock_minutes'])) : (int)($user['auto_lock_minutes'] ?? 5);
            if (mb_strlen($name) < 2 || mb_strlen($name) > 120) {
                json_response(['ok' => false, 'error' => 'Name must be 2 to 120 characters.'], 422);
            }
            db()->prepare('UPDATE users SET full_name=?, security_alerts_email=?, auto_lock_minutes=? WHERE user_id=?')
                ->execute([$name, $alertsEmail, $autoLock, $user['user_id']]);
            json_response(['ok' => true]);
        }

        case 'change-account-password': {
            $user = current_user();
            $userId = (int)$user['user_id'];
            $current = (string)($data['current_password'] ?? '');
            $next = (string)($data['new_password'] ?? '');
            if (strlen($next) < 12 || strlen($next) > 72) {
                json_response(['ok' => false, 'error' => 'New account password must be 12 to 72 bytes.'], 422);
            }
            $uStmt = db()->prepare('SELECT auth_password_hash FROM users WHERE user_id=? LIMIT 1');
            $uStmt->execute([$userId]);
            $u = $uStmt->fetch();
            if (!$u || !password_verify($current, $u['auth_password_hash'])) {
                json_response(['ok' => false, 'error' => 'Current Account password is incorrect.'], 403);
            }
            $pdo = db();
            $pdo->beginTransaction();
            $pdo->prepare('UPDATE users SET auth_password_hash=? WHERE user_id=?')->execute([password_hash($next, auth_password_algorithm()), $userId]);
            $pdo->prepare('UPDATE user_sessions SET revoked_at=UTC_TIMESTAMP() WHERE user_id=? AND session_token_hash<>? AND revoked_at IS NULL')
                ->execute([$userId, hash('sha256', session_id())]);
            $pdo->commit();
            event_log($userId, 'account_password_changed');
            notify_user($userId, 'warning', 'Account password changed', 'Your Account password was updated and other sessions were signed out.', true);
            json_response(['ok' => true, 'message' => 'Account password updated. Other sessions were signed out.']);
        }

        case 'email-change-request': {
            $user = current_user();
            $userId = (int)$user['user_id'];
            $currentPassword = (string)($data['current_password'] ?? '');
            $newEmail = trim((string)($data['new_email'] ?? ''));
            $newEmailNorm = mb_strtolower($newEmail, 'UTF-8');

            if (!filter_var($newEmail, FILTER_VALIDATE_EMAIL)) {
                json_response(['ok' => false, 'error' => 'Enter a valid new email address.'], 422);
            }
            if ($newEmailNorm === mb_strtolower($user['email'], 'UTF-8')) {
                json_response(['ok' => false, 'error' => 'New email must differ from your current email.'], 422);
            }
            $uStmt = db()->prepare('SELECT auth_password_hash FROM users WHERE user_id=? LIMIT 1');
            $uStmt->execute([$userId]);
            $u = $uStmt->fetch();
            if (!$u || !password_verify($currentPassword, $u['auth_password_hash'])) {
                json_response(['ok' => false, 'error' => 'Current Account password is incorrect.'], 403);
            }
            $dup = db()->prepare('SELECT user_id FROM users WHERE email_normalized=? LIMIT 1');
            $dup->execute([$newEmailNorm]);
            if ($dup->fetch()) {
                json_response(['ok' => false, 'error' => 'That email address is already registered to another account.'], 409);
            }

            $otp = create_otp_code($userId, 'email_change', $newEmail, (int)($config['otp_ttl_minutes'] ?? 15));
            $res = ['ok' => true, 'message' => 'A 6-digit verification code was sent to ' . $newEmail . '.'];
            if (Mailer::isSmtpConfigured($config)) {
                $sent = Mailer::sendOtp($config, $newEmail, 'Confirm your new KeyNest email: ' . $otp, 'Confirm email address change', $otp, 'Enter this 6-digit code in KeyNest to verify your new email address.', null, null, (int)($config['otp_ttl_minutes'] ?? 15));
                if (!$sent) {
                    $smtpErr = Mailer::getLastError();
                    if (user_can_show_dev_tokens($config)) {
                        $res['development_otp'] = $otp;
                        $res['message'] = 'SMTP delivery failed (' . ($smtpErr ?: 'see storage/keynest_error.log') . '). Enter this development OTP code to confirm.';
                    } else {
                        json_response(['ok' => false, 'error' => is_dev_debug() ? ('SMTP delivery failed: ' . $smtpErr) : 'Could not send verification code to the new email address.'], 503);
                    }
                }
            } elseif (user_can_show_dev_tokens($config)) {
                $res['development_otp'] = $otp;
                $res['message'] = 'Local development mode: use this OTP code to confirm your email change.';
            }
            event_log($userId, 'email_change_requested', ['new_email' => $newEmailNorm]);
            json_response($res);
        }

        case 'email-change-confirm': {
            $user = current_user();
            $userId = (int)$user['user_id'];
            $newEmail = trim((string)($data['new_email'] ?? ''));
            $newEmailNorm = mb_strtolower($newEmail, 'UTF-8');
            $otp = trim((string)($data['otp'] ?? ''));
            if (!filter_var($newEmail, FILTER_VALIDATE_EMAIL)) {
                json_response(['ok' => false, 'error' => 'Invalid email address.'], 422);
            }
            $check = verify_otp_code('email_change', $newEmailNorm, $otp);
            if (!$check['ok'] || (int)$check['otp']['user_id'] !== $userId) {
                json_response(['ok' => false, 'error' => $check['error'] ?? 'Invalid code.'], 422);
            }
            $oldEmail = $user['email'];
            try {
                db()->prepare('UPDATE users SET email=?, email_normalized=?, email_verified_at=UTC_TIMESTAMP() WHERE user_id=?')
                    ->execute([$newEmail, $newEmailNorm, $userId]);
            } catch (PDOException $e) {
                if ((string)$e->getCode() === '23000') {
                    json_response(['ok' => false, 'error' => 'That email address is already taken.'], 409);
                }
                throw $e;
            }
            event_log($userId, 'email_changed', ['from' => $oldEmail, 'to' => $newEmail]);
            notify_user($userId, 'warning', 'Account email changed', "Your KeyNest account email was changed from {$oldEmail} to {$newEmail}.", true);
            if (Mailer::isSmtpConfigured($config)) {
                Mailer::sendSecurityAlert($config, $oldEmail, 'KeyNest Email Address Changed', 'Your KeyNest email was changed', "Your KeyNest sign-in email was changed to {$newEmail}. If you did not authorize this, contact support immediately.", ['Previous Email' => $oldEmail, 'New Email' => $newEmail]);
            }
            json_response(['ok' => true, 'email' => $newEmail, 'message' => 'Email address updated and verified.']);
        }

        case 'emergency-list': {
            $user = current_user();
            $userId = (int)$user['user_id'];
            $emailNorm = mb_strtolower($user['email'], 'UTF-8');

            $outStmt = db()->prepare('SELECT emergency_id,contact_name,contact_email,wait_hours,status,requested_at,grant_after,resolved_at,created_at,(encrypted_handoff IS NOT NULL) AS has_handoff FROM emergency_contacts WHERE owner_user_id=? ORDER BY created_at DESC');
            $outStmt->execute([$userId]);

            $inStmt = db()->prepare('SELECT e.emergency_id,u.full_name AS owner_name,u.email AS owner_email,e.wait_hours,e.status,e.requested_at,e.grant_after,e.resolved_at,(e.encrypted_handoff IS NOT NULL) AS has_handoff FROM emergency_contacts e JOIN users u ON u.user_id=e.owner_user_id WHERE e.contact_email_normalized=? AND e.status<>? ORDER BY e.created_at DESC');
            $inStmt->execute([$emailNorm, 'revoked']);
            $incoming = $inStmt->fetchAll();
            foreach ($incoming as &$inc) {
                if ($inc['status'] === 'requested' && $inc['grant_after'] && strtotime($inc['grant_after'] . ' UTC') <= time()) {
                    db()->prepare('UPDATE emergency_contacts SET status=?, resolved_at=UTC_TIMESTAMP() WHERE emergency_id=? AND status=?')
                        ->execute(['approved', $inc['emergency_id'], 'requested']);
                    $inc['status'] = 'approved';
                }
            }
            unset($inc);

            json_response(['ok' => true, 'outgoing' => $outStmt->fetchAll(), 'incoming' => $incoming]);
        }

        case 'emergency-save': {
            $user = current_user();
            $userId = (int)$user['user_id'];
            $name = trim((string)($data['contact_name'] ?? ''));
            $email = trim((string)($data['contact_email'] ?? ''));
            $emailNorm = mb_strtolower($email, 'UTF-8');
            $waitHours = max(1, min(720, (int)($data['wait_hours'] ?? 48)));
            $handoffB64 = (string)($data['encrypted_handoff'] ?? '');
            $nonceB64 = (string)($data['handoff_nonce'] ?? '');

            if (mb_strlen($name) < 2 || mb_strlen($name) > 120 || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
                json_response(['ok' => false, 'error' => 'Enter a contact name and valid email address.'], 422);
            }
            if ($emailNorm === mb_strtolower($user['email'], 'UTF-8')) {
                json_response(['ok' => false, 'error' => 'You cannot add yourself as an emergency contact.'], 422);
            }

            $handoffBin = null;
            $nonceBin = null;
            if ($handoffB64 !== '' && $nonceB64 !== '') {
                $handoffBin = base64_decode($handoffB64, true);
                $nonceBin = base64_decode($nonceB64, true);
                if (!$handoffBin || strlen($handoffBin) > 131072 || !$nonceBin || strlen($nonceBin) !== 12) {
                    json_response(['ok' => false, 'error' => 'Encrypted emergency handoff payload is invalid.'], 422);
                }
            }

            db()->prepare(
                'INSERT INTO emergency_contacts (owner_user_id,contact_name,contact_email,contact_email_normalized,wait_hours,status,encrypted_handoff,handoff_nonce) VALUES (?,?,?,?,?,?,?,?) '
                . 'ON DUPLICATE KEY UPDATE contact_name=VALUES(contact_name),contact_email=VALUES(contact_email),wait_hours=VALUES(wait_hours),status=?,encrypted_handoff=COALESCE(VALUES(encrypted_handoff),encrypted_handoff),handoff_nonce=COALESCE(VALUES(handoff_nonce),handoff_nonce)'
            )->execute([$userId, $name, $email, $emailNorm, $waitHours, 'active', $handoffBin, $nonceBin, 'active']);

            event_log($userId, 'emergency_contact_added', ['contact' => $emailNorm, 'wait_hours' => $waitHours]);
            notify_user($userId, 'info', 'Emergency contact configured', "{$name} ({$email}) was configured as a trusted emergency contact ({$waitHours}h waiting period).", false);
            json_response(['ok' => true]);
        }

        case 'emergency-delete': {
            $user = current_user();
            $id = (int)($data['emergency_id'] ?? 0);
            db()->prepare('DELETE FROM emergency_contacts WHERE emergency_id=? AND owner_user_id=?')->execute([$id, $user['user_id']]);
            event_log((int)$user['user_id'], 'emergency_contact_removed', ['emergency_id' => $id]);
            json_response(['ok' => true]);
        }

        case 'emergency-request': {
            $user = current_user();
            $id = (int)($data['emergency_id'] ?? 0);
            $emailNorm = mb_strtolower($user['email'], 'UTF-8');
            $stmt = db()->prepare('SELECT emergency_id,owner_user_id,contact_name,wait_hours,status FROM emergency_contacts WHERE emergency_id=? AND contact_email_normalized=? LIMIT 1');
            $stmt->execute([$id, $emailNorm]);
            $row = $stmt->fetch();
            if (!$row || !in_array($row['status'], ['active', 'rejected'], true)) {
                json_response(['ok' => false, 'error' => 'Emergency contact record is unavailable for request.'], 422);
            }
            $waitHours = (int)$row['wait_hours'];
            db()->prepare('UPDATE emergency_contacts SET status=?, requested_at=UTC_TIMESTAMP(), grant_after=DATE_ADD(UTC_TIMESTAMP(),INTERVAL ? HOUR), resolved_at=NULL WHERE emergency_id=?')
                ->execute(['requested', $waitHours, $id]);

            event_log((int)$row['owner_user_id'], 'emergency_access_requested', ['by' => $emailNorm]);
            notify_user(
                (int)$row['owner_user_id'],
                'critical',
                'Emergency access requested',
                "{$row['contact_name']} ({$user['email']}) requested emergency access. Approve or reject within {$waitHours} hours before access is granted.",
                true,
                ['Contact' => $user['email'], 'Waiting Period' => $waitHours . ' hours']
            );
            json_response(['ok' => true, 'message' => 'Emergency access requested. The vault owner has been notified.']);
        }

        case 'emergency-respond': {
            $user = current_user();
            $id = (int)($data['emergency_id'] ?? 0);
            $decision = (string)($data['decision'] ?? '');
            if (!in_array($decision, ['approved', 'rejected', 'revoked'], true)) {
                json_response(['ok' => false, 'error' => 'Invalid decision.'], 422);
            }
            $stmt = db()->prepare('UPDATE emergency_contacts SET status=?, resolved_at=UTC_TIMESTAMP() WHERE emergency_id=? AND owner_user_id=?');
            $stmt->execute([$decision, $id, $user['user_id']]);
            if ($stmt->rowCount() === 0) {
                json_response(['ok' => false, 'error' => 'Emergency record not found.'], 404);
            }
            event_log((int)$user['user_id'], 'emergency_access_' . $decision, ['emergency_id' => $id]);
            json_response(['ok' => true]);
        }

        case 'emergency-claim': {
            $user = current_user();
            $id = (int)($data['emergency_id'] ?? 0);
            $emailNorm = mb_strtolower($user['email'], 'UTF-8');
            $stmt = db()->prepare('SELECT emergency_id,owner_user_id,status,grant_after,encrypted_handoff,handoff_nonce FROM emergency_contacts WHERE emergency_id=? AND contact_email_normalized=? LIMIT 1');
            $stmt->execute([$id, $emailNorm]);
            $row = $stmt->fetch();
            if (!$row) {
                json_response(['ok' => false, 'error' => 'Emergency record not found.'], 404);
            }
            if ($row['status'] === 'requested' && $row['grant_after'] && strtotime($row['grant_after'] . ' UTC') <= time()) {
                db()->prepare('UPDATE emergency_contacts SET status=?, resolved_at=UTC_TIMESTAMP() WHERE emergency_id=?')->execute(['approved', $id]);
                $row['status'] = 'approved';
            }
            if ($row['status'] !== 'approved') {
                json_response(['ok' => false, 'error' => 'Emergency access has not been granted yet.'], 403);
            }
            event_log((int)$row['owner_user_id'], 'emergency_handoff_claimed', ['by' => $emailNorm]);
            json_response([
                'ok' => true,
                'owner_user_id' => (int)$row['owner_user_id'],
                'encrypted_handoff' => $row['encrypted_handoff'] ? base64_encode($row['encrypted_handoff']) : null,
                'handoff_nonce' => $row['handoff_nonce'] ? base64_encode($row['handoff_nonce']) : null,
            ]);
        }

        case 'admin-overview': {
            $user = current_user();
            require_admin($user);
            $pdo = db();
            $stats = [
                'total_users' => (int)$pdo->query('SELECT COUNT(*) FROM users')->fetchColumn(),
                'verified_users' => (int)$pdo->query('SELECT COUNT(*) FROM users WHERE email_verified_at IS NOT NULL')->fetchColumn(),
                'unverified_users' => (int)$pdo->query('SELECT COUNT(*) FROM users WHERE email_verified_at IS NULL')->fetchColumn(),
                'suspended_users' => (int)$pdo->query("SELECT COUNT(*) FROM users WHERE account_status='suspended'")->fetchColumn(),
                'totp_users' => (int)$pdo->query('SELECT COUNT(*) FROM users WHERE totp_enabled=1')->fetchColumn(),
                'face_users' => (int)$pdo->query('SELECT COUNT(*) FROM users WHERE face_auth_enabled=1')->fetchColumn(),
                'active_sessions' => (int)$pdo->query('SELECT COUNT(*) FROM user_sessions WHERE revoked_at IS NULL AND expires_at>UTC_TIMESTAMP()')->fetchColumn(),
                'failed_logins_24h' => (int)$pdo->query("SELECT COUNT(*) FROM security_events WHERE event_type IN ('login_failed','2fa_failed','face_login_failed') AND created_at>=DATE_SUB(UTC_TIMESTAMP(),INTERVAL 24 HOUR)")->fetchColumn(),
                'vaults_initialized' => (int)$pdo->query('SELECT COUNT(*) FROM vault_settings')->fetchColumn(),
            ];
            json_response(['ok' => true, 'stats' => $stats]);
        }

        case 'admin-users': {
            $user = current_user();
            require_admin($user);
            $stmt = db()->query(
                'SELECT u.user_id,u.full_name,u.email,u.email_verified_at,u.account_status,u.role,u.totp_enabled,u.face_auth_enabled,u.last_login_at,u.created_at,'
                . 'EXISTS(SELECT 1 FROM vault_settings vs WHERE vs.user_id=u.user_id) AS has_vault,'
                . '(SELECT COUNT(*) FROM vault_items vi WHERE vi.user_id=u.user_id) AS item_count,'
                . '(SELECT COUNT(*) FROM user_sessions us WHERE us.user_id=u.user_id AND us.revoked_at IS NULL AND us.expires_at>UTC_TIMESTAMP()) AS active_sessions '
                . 'FROM users u ORDER BY u.created_at DESC LIMIT 500'
            );
            json_response(['ok' => true, 'users' => $stmt->fetchAll()]);
        }

        case 'admin-status': {
            $user = current_user();
            require_admin($user);
            $target = (int)($data['user_id'] ?? 0);
            $status = (string)($data['status'] ?? '');
            if ($target === (int)$user['user_id'] || !in_array($status, ['active', 'suspended'], true)) {
                json_response(['ok' => false, 'error' => 'Invalid account status change.'], 422);
            }
            $upd = db()->prepare('UPDATE users SET account_status=? WHERE user_id=? AND role<>?');
            $upd->execute([$status, $target, 'admin']);
            if ($upd->rowCount() === 0) {
                json_response(['ok' => false, 'error' => 'User not found or protected admin account.'], 404);
            }
            if ($status === 'suspended') {
                db()->prepare('UPDATE user_sessions SET revoked_at=UTC_TIMESTAMP() WHERE user_id=? AND revoked_at IS NULL')->execute([$target]);
            }
            db()->prepare('INSERT INTO admin_audit_events (admin_user_id,target_user_id,action,metadata_json) VALUES (?,?,?,?)')
                ->execute([$user['user_id'], $target, 'account_status_changed', json_encode(['status' => $status])]);
            event_log((int)$user['user_id'], 'admin_account_status_changed', ['target_user_id' => $target, 'status' => $status]);
            json_response(['ok' => true]);
        }

        case 'admin-revoke-sessions': {
            $user = current_user();
            require_admin($user);
            $target = (int)($data['user_id'] ?? 0);
            if ($target <= 0 || $target === (int)$user['user_id']) {
                json_response(['ok' => false, 'error' => 'Invalid target user.'], 422);
            }
            $stmt = db()->prepare('UPDATE user_sessions SET revoked_at=UTC_TIMESTAMP() WHERE user_id=? AND revoked_at IS NULL');
            $stmt->execute([$target]);
            db()->prepare('INSERT INTO admin_audit_events (admin_user_id,target_user_id,action,metadata_json) VALUES (?,?,?,?)')
                ->execute([$user['user_id'], $target, 'sessions_revoked', json_encode(['count' => $stmt->rowCount()])]);
            event_log((int)$user['user_id'], 'admin_sessions_revoked', ['target_user_id' => $target]);
            json_response(['ok' => true, 'revoked' => $stmt->rowCount()]);
        }

        case 'admin-events': {
            $user = current_user();
            require_admin($user);
            $stmt = db()->query('SELECT e.event_type,e.created_at,e.ip_prefix,e.device_summary,e.metadata_json,u.email FROM security_events e LEFT JOIN users u ON u.user_id=e.user_id ORDER BY e.created_at DESC LIMIT 200');
            $auditStmt = db()->query('SELECT a.action,a.created_at,a.metadata_json,admin_u.email AS admin_email,target_u.email AS target_email FROM admin_audit_events a LEFT JOIN users admin_u ON admin_u.user_id=a.admin_user_id LEFT JOIN users target_u ON target_u.user_id=a.target_user_id ORDER BY a.created_at DESC LIMIT 100');
            json_response(['ok' => true, 'events' => $stmt->fetchAll(), 'audit_events' => $auditStmt->fetchAll()]);
        }

        default:
            json_response(['ok' => false, 'error' => 'Endpoint not found.'], 404);
    }
    json_response(['ok' => false, 'error' => 'Method not allowed.'], 405);
} catch (PDOException $e) {
    $code = (string)$e->getCode();
    $driverCode = (int)($e->errorInfo[1] ?? 0);
    app_log('ERROR', 'Database exception in [' . $action . ']', [
        'sqlstate' => $code,
        'driver_code' => $driverCode,
        'message' => $e->getMessage(),
        'file' => basename($e->getFile()) . ':' . $e->getLine(),
    ]);
    if (is_dev_debug()) {
        $hint = '';
        if ($driverCode === 2002 || $driverCode === 2003 || str_contains($e->getMessage(), '2002')) {
            $hint = ' Start MySQL in XAMPP Control Panel.';
        } elseif ($driverCode === 1049) {
            $hint = ' Create/import the `keynest` database from database/migrations/001_initial.sql and 002_saas_upgrade.sql.';
        } elseif ($driverCode === 1146 || $driverCode === 1054) {
            $hint = ' Run database/migrations/002_saas_upgrade.sql in phpMyAdmin.';
        }
        json_response(['ok' => false, 'error' => 'Database error (' . $code . '): ' . $e->getMessage() . $hint], 500);
    }
    json_response(['ok' => false, 'error' => 'Database service error. Please try again shortly.'], 500);
} catch (Throwable $e) {
    app_log('ERROR', 'Unhandled exception in [' . $action . ']', [
        'class' => get_class($e),
        'message' => $e->getMessage(),
        'file' => basename($e->getFile()) . ':' . $e->getLine(),
    ]);
    $msg = is_dev_debug()
        ? ('Server error [' . get_class($e) . ']: ' . $e->getMessage() . ' (' . basename($e->getFile()) . ':' . $e->getLine() . ')')
        : 'The request could not be completed. Try again.';
    json_response(['ok' => false, 'error' => $msg], 500);
}
