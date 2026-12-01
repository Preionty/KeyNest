<?php
declare(strict_types=1);

final class Totp
{
    private const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    public static function generateSecret(int $byteLength = 20): string
    {
        return self::base32Encode(random_bytes($byteLength));
    }

    public static function getProvisioningUri(string $issuer, string $accountLabel, string $base32Secret): string
    {
        $cleanIssuer = rawurlencode($issuer);
        $cleanAccount = rawurlencode($accountLabel);
        return "otpauth://totp/{$cleanIssuer}:{$cleanAccount}?secret=" . rawurlencode($base32Secret)
            . "&issuer={$cleanIssuer}&algorithm=SHA1&digits=6&period=30";
    }

    public static function verifyCode(string $base32Secret, string $code, int $window = 1, int $period = 30): bool
    {
        $normalized = preg_replace('/\s+/', '', $code);
        if (!preg_match('/^\d{6}$/', $normalized)) {
            return false;
        }
        $secretBytes = self::base32Decode($base32Secret);
        if ($secretBytes === '') {
            return false;
        }
        $timeSlice = (int)floor(time() / $period);
        for ($offset = -$window; $offset <= $window; $offset++) {
            $expected = self::hotp($secretBytes, $timeSlice + $offset);
            if (hash_equals($expected, $normalized)) {
                return true;
            }
        }
        return false;
    }

    public static function generateBackupCodes(int $count = 8): array
    {
        $chars = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';
        $max = strlen($chars) - 1;
        $codes = [];
        for ($i = 0; $i < $count; $i++) {
            $part1 = '';
            $part2 = '';
            for ($j = 0; $j < 4; $j++) {
                $part1 .= $chars[random_int(0, $max)];
                $part2 .= $chars[random_int(0, $max)];
            }
            $codes[] = $part1 . '-' . $part2;
        }
        return $codes;
    }

    private static function hotp(string $secretBytes, int $counter): string
    {
        $binCounter = pack('N*', 0, $counter);
        $hash = hash_hmac('sha1', $binCounter, $secretBytes, true);
        $offset = ord($hash[19]) & 0x0F;
        $value = (
            ((ord($hash[$offset]) & 0x7F) << 24) |
            ((ord($hash[$offset + 1]) & 0xFF) << 16) |
            ((ord($hash[$offset + 2]) & 0xFF) << 8) |
            (ord($hash[$offset + 3]) & 0xFF)
        );
        return str_pad((string)($value % 1000000), 6, '0', STR_PAD_LEFT);
    }

    private static function base32Encode(string $data): string
    {
        $binary = '';
        $len = strlen($data);
        for ($i = 0; $i < $len; $i++) {
            $binary .= str_pad(decbin(ord($data[$i])), 8, '0', STR_PAD_LEFT);
        }
        $out = '';
        foreach (str_split($binary, 5) as $chunk) {
            if (strlen($chunk) < 5) {
                $chunk = str_pad($chunk, 5, '0', STR_PAD_RIGHT);
            }
            $out .= self::ALPHABET[bindec($chunk)];
        }
        return $out;
    }

    private static function base32Decode(string $base32): string
    {
        $clean = strtoupper(preg_replace('/[^A-Z2-7]/i', '', $base32));
        if ($clean === '') {
            return '';
        }
        $binary = '';
        $len = strlen($clean);
        for ($i = 0; $i < $len; $i++) {
            $pos = strpos(self::ALPHABET, $clean[$i]);
            if ($pos === false) {
                return '';
            }
            $binary .= str_pad(decbin($pos), 5, '0', STR_PAD_LEFT);
        }
        $out = '';
        foreach (str_split($binary, 8) as $byte) {
            if (strlen($byte) === 8) {
                $out .= chr(bindec($byte));
            }
        }
        return $out;
    }
}
