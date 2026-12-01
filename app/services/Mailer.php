<?php
declare(strict_types=1);

use PHPMailer\PHPMailer\Exception as PHPMailerException;
use PHPMailer\PHPMailer\PHPMailer;

final class Mailer
{
    private static string $lastError = '';

    public static function getLastError(): string
    {
        return self::$lastError;
    }

    public static function isSmtpConfigured(array $config): bool
    {
        $transport = strtolower((string)($config['mail_transport'] ?? 'smtp'));
        if ($transport === 'php_mail') {
            return filter_var((string)($config['mail_from'] ?? ''), FILTER_VALIDATE_EMAIL) !== false;
        }
        if ($transport !== 'smtp') {
            return false;
        }
        $host = trim((string)($config['smtp_host'] ?? ''));
        $useAuth = !empty($config['smtp_auth']);
        $user = trim((string)($config['smtp_username'] ?? ''));
        $pass = (string)($config['smtp_password'] ?? '');
        if ($host === '' || $host === 'smtp.example.com') {
            return false;
        }
        if ($useAuth && ($user === '' || $user === 'your-email@gmail.com' || $pass === '' || $pass === 'replace-with-provider-app-password' || $pass === 'your-16-char-app-password')) {
            return false;
        }
        return filter_var((string)($config['mail_from'] ?? ''), FILTER_VALIDATE_EMAIL) !== false;
    }

    public static function sendOtp(array $config, string $email, string $subject, string $headline, string $otpCode, string $description, ?string $actionUrl = null, ?string $actionLabel = null, int $ttlMinutes = 15): bool
    {
        $safeOtp = preg_replace('/[^0-9A-Za-z-]/', '', $otpCode);
        $text = "{$headline}\n\n{$description}\n\nVerification code: {$safeOtp}\nValid for {$ttlMinutes} minutes.\n";
        if ($actionUrl) {
            $text .= "\nOr open this link:\n{$actionUrl}\n";
        }
        $text .= "\nIf you did not request this, you can safely ignore this email or review your KeyNest security activity.\n";

        $esc = static fn(string $v): string => htmlspecialchars($v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $actionHtml = '';
        if ($actionUrl && filter_var($actionUrl, FILTER_VALIDATE_URL)) {
            $btnLabel = $esc($actionLabel ?: 'Verify in KeyNest');
            $btnHref = $esc($actionUrl);
            $actionHtml = "<p style=\"margin:22px 0 0\"><a href=\"{$btnHref}\" style=\"display:inline-block;padding:12px 20px;background:#087d6d;color:#ffffff;text-decoration:none;border-radius:10px;font-weight:700;font-size:14px\">{$btnLabel}</a></p>";
        }

        $html = self::wrapHtmlLayout(
            $esc($headline),
            "<p style=\"margin:0 0 18px;color:#4a5a57;font-size:15px;line-height:1.6\">{$esc($description)}</p>"
            . "<div style=\"margin:20px 0;padding:18px 20px;background:#eef8f5;border:1px solid #cbe6dd;border-radius:12px;text-align:center\">"
            . "<div style=\"font-size:11px;letter-spacing:1.4px;text-transform:uppercase;color:#087d6d;font-weight:700;margin-bottom:6px\">One-Time Code</div>"
            . "<div style=\"font-family:ui-monospace,Consolas,monospace;font-size:30px;font-weight:800;letter-spacing:8px;color:#142321\">{$esc($safeOtp)}</div>"
            . "<div style=\"font-size:12px;color:#62726f;margin-top:8px\">Expires in {$ttlMinutes} minutes · Never share this code</div>"
            . "</div>"
            . $actionHtml
        );

        return self::send($config, $email, $subject, $text, $html);
    }

    public static function sendSecurityAlert(array $config, string $email, string $subject, string $headline, string $details, array $metaRows = []): bool
    {
        $text = "{$headline}\n\n{$details}\n";
        foreach ($metaRows as $k => $v) {
            $text .= "- {$k}: {$v}\n";
        }
        $text .= "\nIf this was not you, sign in to KeyNest immediately, revoke unknown sessions, and update your Account password.\n";

        $esc = static fn(string $v): string => htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $rowsHtml = '';
        if ($metaRows) {
            $rowsHtml .= '<table style="width:100%;border-collapse:collapse;margin:18px 0;font-size:13px">';
            foreach ($metaRows as $k => $v) {
                $rowsHtml .= '<tr><td style="padding:8px 10px;border-bottom:1px solid #e6ecea;color:#687774;font-weight:600;width:36%">' . $esc((string)$k) . '</td>'
                    . '<td style="padding:8px 10px;border-bottom:1px solid #e6ecea;color:#172321">' . $esc((string)$v) . '</td></tr>';
            }
            $rowsHtml .= '</table>';
        }

        $html = self::wrapHtmlLayout(
            $esc($headline),
            "<p style=\"margin:0 0 14px;color:#4a5a57;font-size:15px;line-height:1.6\">{$esc($details)}</p>"
            . $rowsHtml
            . "<p style=\"margin:16px 0 0;padding:12px 14px;background:#fff8eb;border:1px solid #f2dfba;border-radius:10px;color:#735622;font-size:13px;line-height:1.55\">"
            . "If you did not perform this action, sign in immediately to revoke active sessions and secure your account.</p>"
        );

        return self::send($config, $email, $subject, $text, $html);
    }

    public static function send(array $config, string $email, string $subject, string $textBody, ?string $htmlBody = null): bool
    {
        self::$lastError = '';

        if (!filter_var($email, FILTER_VALIDATE_EMAIL) || preg_match('/[\r\n]/', $subject)) {
            self::$lastError = 'Invalid recipient email address or subject.';
            return false;
        }
        $fromEmail = trim((string)($config['mail_from'] ?? ''));
        if (!filter_var($fromEmail, FILTER_VALIDATE_EMAIL)) {
            self::$lastError = 'Invalid SMTP_FROM_EMAIL / mail_from configuration.';
            return false;
        }
        $fromName = trim(str_replace(["\r", "\n"], '', (string)($config['mail_from_name'] ?? 'KeyNest Security')));
        $safeSubject = str_replace(["\r", "\n"], '', $subject);
        $transport = strtolower((string)($config['mail_transport'] ?? 'smtp'));

        if ($transport === 'php_mail') {
            $ok = @mail($email, $safeSubject, $textBody, 'From: ' . $fromEmail . "\r\nContent-Type: text/plain; charset=UTF-8\r\n");
            if (!$ok) {
                self::$lastError = 'PHP mail() returned false.';
            }
            return $ok;
        }

        if ($transport !== 'smtp') {
            self::$lastError = 'Unsupported mail_transport: ' . $transport;
            return false;
        }

        $autoload = dirname(__DIR__, 2) . '/vendor/autoload.php';
        if (is_file($autoload)) {
            require_once $autoload;
        }
        if (!class_exists(PHPMailer::class)) {
            self::$lastError = 'PHPMailer is not installed (vendor/autoload.php missing).';
            if (function_exists('app_log')) {
                app_log('ERROR', self::$lastError);
            }
            return false;
        }

        $host = trim((string)($config['smtp_host'] ?? ''));
        $port = (int)($config['smtp_port'] ?? 587);
        $encryption = strtolower(trim((string)($config['smtp_security'] ?? 'tls')));
        $useAuth = !empty($config['smtp_auth']);
        $username = trim((string)($config['smtp_username'] ?? ''));
        $password = (string)($config['smtp_password'] ?? '');
        $timeout = max(3, min(30, (int)($config['smtp_timeout'] ?? 15)));

        if ($host === '') {
            self::$lastError = 'SMTP_HOST is not configured.';
            return false;
        }
        if ($useAuth && ($username === '' || $password === '')) {
            self::$lastError = 'SMTP_USERNAME or SMTP_PASSWORD is empty.';
            return false;
        }

        $debugLines = [];
        try {
            $mail = new PHPMailer(true);
            $mail->isSMTP();
            $mail->Host = $host;
            $mail->Port = $port;
            $mail->Timeout = $timeout;
            $mail->CharSet = PHPMailer::CHARSET_UTF8;

            if ($encryption === 'ssl' || $encryption === 'smtps') {
                $mail->SMTPSecure = PHPMailer::ENCRYPTION_SMTPS;
            } elseif ($encryption === 'tls' || $encryption === 'starttls') {
                $mail->SMTPSecure = PHPMailer::ENCRYPTION_STARTTLS;
            } else {
                $mail->SMTPSecure = '';
                $mail->SMTPAutoTLS = false;
            }

            $mail->SMTPAuth = $useAuth;
            if ($useAuth) {
                $mail->Username = $username;
                $mail->Password = $password;
            }

            $mail->SMTPDebug = 2;
            $mail->Debugoutput = static function (string $str) use (&$debugLines): void {
                if (stripos($str, 'CLIENT -> SERVER: ') !== false && preg_match('/^[A-Za-z0-9+\/=]{16,}$/', trim(substr($str, stripos($str, 'CLIENT -> SERVER: ') + 18)))) {
                    return; // Never record base64 auth credentials in logs
                }
                $debugLines[] = trim($str);
            };

            $mail->setFrom($fromEmail, $fromName);
            $mail->addAddress($email);
            $mail->Subject = $safeSubject;

            if ($htmlBody !== null && $htmlBody !== '') {
                $mail->isHTML(true);
                $mail->Body = $htmlBody;
                $mail->AltBody = $textBody;
            } else {
                $mail->isHTML(false);
                $mail->Body = $textBody;
            }

            $mail->send();
            return true;
        } catch (PHPMailerException $e) {
            self::$lastError = $e->getMessage() ?: 'PHPMailer SMTP error.';
            if (function_exists('app_log')) {
                app_log('ERROR', 'PHPMailer SMTP send failed', [
                    'recipient' => $email,
                    'host' => $host,
                    'port' => $port,
                    'encryption' => $encryption,
                    'error' => self::$lastError,
                    'trace' => array_slice($debugLines, -8),
                ]);
            }
            return false;
        } catch (Throwable $e) {
            self::$lastError = $e->getMessage();
            if (function_exists('app_log')) {
                app_log('ERROR', 'Unexpected mail failure', ['error' => $e->getMessage()]);
            }
            return false;
        }
    }

    private static function wrapHtmlLayout(string $heading, string $innerHtml): string
    {
        return '<!doctype html><html><body style="margin:0;padding:24px;background:#f3f7f6;font-family:Inter,Segoe UI,Arial,sans-serif;color:#172321">'
            . '<div style="max-width:540px;margin:0 auto;background:#ffffff;border:1px solid #e1eae7;border-radius:16px;padding:28px;box-shadow:0 10px 30px rgba(18,42,36,0.06)">'
            . '<div style="font-size:18px;font-weight:800;color:#087d6d;letter-spacing:-0.4px;margin-bottom:18px">KeyNest</div>'
            . '<h1 style="margin:0 0 12px;font-size:22px;line-height:1.25;color:#142321">' . $heading . '</h1>'
            . $innerHtml
            . '<hr style="border:0;border-top:1px solid #e8efec;margin:24px 0 14px">'
            . '<div style="font-size:12px;color:#788885;line-height:1.5">KeyNest Zero-Knowledge Password Vault · Automated Security Notice</div>'
            . '</div></body></html>';
    }
}
