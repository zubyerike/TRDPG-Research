<?php
/*
 * Ideal-condition microbenchmark for password-generation primitives.
 *
 * Scope:
 * - HOTP: HMAC-SHA1 with dynamic truncation and a six-digit result.
 * - TOTP: HMAC-SHA256 with a 30-second time counter.
 * - HKDF-SHA256: extract-and-expand key derivation.
 * - Proposed TRDPG: direct SHA-256 derivation from concatenated context.
 *
 * This script excludes database access, web-server overhead, policy mapping,
 * file I/O, user interface rendering, and network communication. Results
 * therefore measure the cryptographic/primitives core under identical
 * PHP, hardware, and operating-system conditions.
 */

// Number of derivations in each timing round.
$batch = 20000;

// More rounds reduce the effect of transient scheduler and cache variation.
$rounds = 7;

// Shared, fixed benchmark inputs keep the schemes on comparable conditions.
$key = 'MasterSecret123';
$salt = 'FixedSalt';
$service = 'example.com';
$user = 'user@example.com';
$counter = 123456789;

/**
 * Apply RFC 4226 dynamic truncation and a decimal modulo.
 *
 * This is the token-to-output conversion used for HOTP and TOTP.
 */
function truncateHOTP($hash, $digits = 6)
{
    $offset = ord($hash[strlen($hash) - 1]) & 0x0f;
    $binary =
        ((ord($hash[$offset]) & 0x7f) << 24) |
        ((ord($hash[$offset + 1]) & 0xff) << 16) |
        ((ord($hash[$offset + 2]) & 0xff) << 8) |
        (ord($hash[$offset + 3]) & 0xff);
    return $binary % (10 ** $digits);
}

// Closures implement one derivation for each benchmarked scheme.
$tests = [
    'HOTP-SHA1' => function ($i) use ($key, $counter) {
        // Pack the event counter as the two 32-bit HOTP moving-factor words.
        $message = pack('N2', 0, $counter + $i);
        $hash = hash_hmac('sha1', $message, $key, true);
        truncateHOTP($hash);
    },
    'TOTP-SHA256' => function ($i) use ($key, $counter) {
        // Convert Unix time into a 30-second TOTP time counter.
        $timeCounter = intdiv($counter, 30);
        $message = pack('N2', 0, $timeCounter);
        $hash = hash_hmac('sha256', $message, $key, true);
        truncateHOTP($hash);
    },
    'HKDF-SHA256' => function ($i) use ($key, $salt, $service, $user, $counter) {
        // Minimal RFC 5869-style extract-and-expand representation.
        $prk = hash_hmac('sha256', $key, $salt, true);
        $context = $service . '|' . $user . '|' . intdiv($counter, 30);
        hash_hmac('sha256', $prk . $context . chr(1), $prk, true);
    },
    'Proposed-SHA256' => function ($i) use ($key, $service, $user, $counter) {
        // Concatenate master secret, service, identifier, and time index.
        $context = $key . '|' . $service . '|' . $user . '|' . intdiv($counter, 30);
        hash('sha256', $context);
    },
];

// Run all schemes and report median, minimum, and maximum microseconds.
foreach ($tests as $name => $test) {
    $times = [];
    for ($r = 0; $r < $rounds; $r++) {
        $start = hrtime(true);
        for ($i = 0; $i < $batch; $i++) {
            $test($i);
        }
        $times[] = (hrtime(true) - $start) / $batch / 1000;
    }
    sort($times);
    echo $name, ' median_us=', number_format($times[3], 3),
        ' min_us=', number_format($times[0], 3),
        ' max_us=', number_format($times[6], 3), PHP_EOL;
}
