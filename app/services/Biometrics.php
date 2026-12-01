<?php
declare(strict_types=1);

final class Biometrics
{
    public static function deriveUserKey(string $appSecret, int $userId, string $context): string
    {
        return hash_hkdf('sha256', $appSecret, 32, $context . ':user:' . $userId);
    }

    public static function encryptForUser(string $appSecret, int $userId, string $context, string $plaintext): array
    {
        $key = self::deriveUserKey($appSecret, $userId, $context);
        $nonce = random_bytes(12);
        $tag = '';
        $aad = $context . ':v1:' . $userId;
        $ciphertext = openssl_encrypt($plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag, $aad, 16);
        if ($ciphertext === false || strlen($tag) !== 16) {
            throw new RuntimeException('Encryption failed.');
        }
        return [
            'ciphertext' => $ciphertext . $tag,
            'nonce' => $nonce,
        ];
    }

    public static function decryptForUser(string $appSecret, int $userId, string $context, string $ciphertextWithTag, string $nonce): ?string
    {
        if (strlen($ciphertextWithTag) <= 16 || strlen($nonce) !== 12) {
            return null;
        }
        $key = self::deriveUserKey($appSecret, $userId, $context);
        $tag = substr($ciphertextWithTag, -16);
        $ciphertext = substr($ciphertextWithTag, 0, -16);
        $aad = $context . ':v1:' . $userId;
        $plaintext = openssl_decrypt($ciphertext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag, $aad);
        return $plaintext === false ? null : $plaintext;
    }

    /**
     * Validates and normalizes a facial biometric descriptor vector.
     *
     * @param mixed $raw
     * @return float[]|null
     */
    public static function normalizeDescriptor($raw): ?array
    {
        if (!is_array($raw)) {
            return null;
        }
        $count = count($raw);
        if ($count < 64 || $count > 256) {
            return null;
        }
        $vec = [];
        $sumSq = 0.0;
        $sum = 0.0;
        foreach ($raw as $v) {
            if (!is_int($v) && !is_float($v)) {
                return null;
            }
            $f = (float)$v;
            if (!is_finite($f) || abs($f) > 1000.0) {
                return null;
            }
            $vec[] = $f;
            $sum += $f;
            $sumSq += $f * $f;
        }
        $norm = sqrt($sumSq);
        if ($norm < 0.01) {
            return null;
        }
        $mean = $sum / $count;
        $variance = 0.0;
        foreach ($vec as $i => $val) {
            $diff = $val - $mean;
            $variance += $diff * $diff;
            $vec[$i] = round($val / $norm, 6);
        }
        if (($variance / $count) < 1e-7) {
            return null;
        }
        return $vec;
    }

    /**
     * Compares two unit-normalized descriptors via cosine similarity & L2 distance.
     */
    public static function compareDescriptors(array $stored, array $probe): array
    {
        $n = count($stored);
        if ($n === 0 || $n !== count($probe)) {
            return ['matched' => false, 'similarity' => 0.0, 'distance' => 999.0];
        }
        $dot = 0.0;
        $distSq = 0.0;
        for ($i = 0; $i < $n; $i++) {
            $a = (float)$stored[$i];
            $b = (float)$probe[$i];
            $dot += $a * $b;
            $diff = $a - $b;
            $distSq += $diff * $diff;
        }
        $distance = sqrt($distSq);
        $matched = $dot >= 0.89 && $distance <= 0.47;
        return [
            'matched' => $matched,
            'similarity' => round($dot, 4),
            'distance' => round($distance, 4),
        ];
    }
}
