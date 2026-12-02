<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/autoload.php';

use TlsVaultStudio\X509Inspector;

$chain = X509Inspector::generateSampleChain();
$info = X509Inspector::inspectPem($chain['leaf_pem']);

if (!$info['valid'] or $info['key_bits'] !== 2048 or !$info['is_time_valid']) {
    throw new RuntimeException('Expected valid 2048-bit leaf certificate');
}

$verify = X509Inspector::verifyChain($chain['leaf_pem'],$chain['root_pem']);
if (!$verify['verified']) {
    throw new RuntimeException('Expected leaf certificate signature to verify against generated Root CA');
}

// Simulate future timestamp +400 days -> must flag expired certificate
$expired = X509Inspector::inspectPem($chain['leaf_pem'], time() + (400 * 86400));
if ($expired['is_time_valid'] !== false or count($expired['warnings']) === 0) {
    throw new RuntimeException('Expected expired certificate warning when clock advances +400 days');
}

echo "[PASS] test_x509\n";
