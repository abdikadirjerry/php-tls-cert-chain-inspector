<?php

declare(strict_types=1);

namespace TlsVaultStudio;

final class X509Inspector
{
    /**
     * Generates a fresh ephemeral Root CA + Leaf TLS PEM chain in memory for instant inspection.
     *
     * @return array{root_pem: string, leaf_pem: string}
     */
    public static function generateSampleChain(): array
    {
        $caKey = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        if ($caKey === false) {
            throw new \RuntimeException('Failed to generate CA private key.');
        }

        $caCsr = openssl_csr_new(
            ['CN' => 'Abdikadir Root PKI CA G1', 'O' => 'Abdikadir Security Lab', 'C' => 'SO'],
            $caKey,
            ['digest_alg' => 'sha256']
        );
        if ($caCsr === false) {
            throw new \RuntimeException('Failed to generate CA CSR.');
        }

        $caCert = openssl_csr_sign($caCsr, null, $caKey, 3650, ['digest_alg' => 'sha256'], 1001);
        if ($caCert === false) {
            throw new \RuntimeException('Failed to self-sign Root CA certificate.');
        }

        $leafKey = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        if ($leafKey === false) {
            throw new \RuntimeException('Failed to generate Leaf private key.');
        }

        $leafCsr = openssl_csr_new(
            ['CN' => 'api.abdikadir.dev', 'O' => 'Abdikadir Edge Services', 'C' => 'SO'],
            $leafKey,
            ['digest_alg' => 'sha256']
        );
        if ($leafCsr === false) {
            throw new \RuntimeException('Failed to generate Leaf CSR.');
        }

        // Sign the leaf CSR using the CA certificate and the CA's private key ($caKey)
        $leafCert = openssl_csr_sign($leafCsr, $caCert, $caKey, 365, ['digest_alg' => 'sha256'], 2048);
        if ($leafCert === false) {
            throw new \RuntimeException('Failed to sign Leaf certificate with CA key.');
        }

        $rootPem = '';
        $leafPem = '';
        openssl_x509_export($caCert, $rootPem);
        openssl_x509_export($leafCert, $leafPem);

        return ['root_pem' => trim($rootPem), 'leaf_pem' => trim($leafPem)];
    }

    /**
     * @return array<string, mixed>
     */
    public static function inspectPem(string $pemText, ?int $nowTimestamp = null): array
    {
        $clean = trim($pemText);
        if ($clean === '' or !str_contains($clean, 'BEGIN CERTIFICATE')) {
            return [
                'valid' => false,
                'error' => 'Input does not contain a valid PEM-encoded X.509 certificate block.',
            ];
        }

        $cert = @openssl_x509_read($clean);
        if ($cert === false) {
            return [
                'valid' => false,
                'error' => 'OpenSSL failed to parse the X.509 ASN.1 structure.',
            ];
        }

        $parsed = openssl_x509_parse($cert, true);
        if (!is_array($parsed)) {
            return ['valid' => false, 'error' => 'Unable to extract X.509 fields.'];
        }

        $pubKey = openssl_pkey_get_public($cert);
        $keyDetails = $pubKey !== false ? (openssl_pkey_get_details($pubKey) ?: []) : [];
        $keyBits = (int) ($keyDetails['bits'] ?? 0);
        $keyType = match ((int) ($keyDetails['type'] ?? -1)) {
            OPENSSL_KEYTYPE_RSA => 'RSA',
            OPENSSL_KEYTYPE_EC => 'ECDSA',
            default => 'UNKNOWN',
        };

        $now = $nowTimestamp ?? time();
        $validFrom = (int) ($parsed['validFrom_time_t'] ?? 0);
        $validTo = (int) ($parsed['validTo_time_t'] ?? 0);
        $daysRemaining = (int) floor(($validTo - $now) / 86400);
        $isTimeValid = $now >= $validFrom and $now <= $validTo;

        $sha256 = strtoupper((string) openssl_x509_fingerprint($cert, 'sha256'));
        $formattedFp = implode(':', str_split($sha256, 2));

        $sigAlg = (string) ($parsed['signatureTypeSN'] ?? 'unknown');
        $warnings = self::auditSecurity($keyType, $keyBits, $sigAlg, $isTimeValid, $daysRemaining);

        return [
            'valid' => true,
            'error' => null,
            'subject' => $parsed['subject'] ?? [],
            'issuer' => $parsed['issuer'] ?? [],
            'serial_hex' => (string) ($parsed['serialNumberHex'] ?? ''),
            'version' => ((int) ($parsed['version'] ?? 2)) + 1,
            'valid_from_utc' => gmdate('Y-m-d H:i:s \U\T\C', $validFrom),
            'valid_to_utc' => gmdate('Y-m-d H:i:s \U\T\C', $validTo),
            'days_remaining' => $daysRemaining,
            'is_time_valid' => $isTimeValid,
            'key_algorithm' => $keyType,
            'key_bits' => $keyBits,
            'signature_algorithm' => $sigAlg,
            'sha256_fingerprint' => $formattedFp,
            'san' => (string) ($parsed['extensions']['subjectAltName'] ?? 'None'),
            'warnings' => $warnings,
        ];
    }

    /**
     * @return array{verified: bool, status: string, detail: string}
     */
    public static function verifyChain(string $leafPem, string $issuerPem): array
    {
        $leaf = @openssl_x509_read(trim($leafPem));
        $issuer = @openssl_x509_read(trim($issuerPem));

        if ($leaf === false or $issuer === false) {
            return [
                'verified' => false,
                'status' => 'PARSE ERROR',
                'detail' => 'Both Leaf and Issuer certificates must be valid PEM blocks.',
            ];
        }

        $issuerPub = openssl_pkey_get_public($issuer);
        if ($issuerPub === false) {
            return [
                'verified' => false,
                'status' => 'KEY EXTRACTION FAILED',
                'detail' => 'Could not extract public key from Issuer CA certificate.',
            ];
        }

        $res = openssl_x509_verify($leaf, $issuerPub);
        if ($res === 1) {
            return [
                'verified' => true,
                'status' => 'CRYPTOGRAPHICALLY VERIFIED',
                'detail' => 'Leaf X.509 signature verified cleanly against Issuer CA public key.',
            ];
        }

        return [
            'verified' => false,
            'status' => 'SIGNATURE MISMATCH',
            'detail' => 'Leaf certificate signature was NOT signed by the supplied Issuer CA.',
        ];
    }

    /**
     * @return list<array{severity: string, rule: string, message: string}>
     */
    private static function auditSecurity(
        string $keyType,
        int $keyBits,
        string $sigAlg,
        bool $isTimeValid,
        int $daysRemaining
    ): array {
        $warnings = [];
        if (!$isTimeValid) {
            $warnings[] = [
                'severity' => 'CRITICAL',
                'rule' => 'CERT_OUTSIDE_VALIDITY_WINDOW',
                'message' => 'Certificate is expired or not yet valid against current UTC clock.',
            ];
        } elseif ($daysRemaining < 30) {
            $warnings[] = [
                'severity' => 'MEDIUM',
                'rule' => 'EXPIRING_SOON',
                'message' => "Certificate expires in {$daysRemaining} days — schedule automated ACME renewal.",
            ];
        }

        if ($keyType === 'RSA' and $keyBits < 2048) {
            $warnings[] = [
                'severity' => 'HIGH',
                'rule' => 'WEAK_RSA_KEY_SIZE',
                'message' => "RSA key size ({$keyBits}-bit) is below NIST 2048-bit minimum.",
            ];
        }

        if (str_contains(strtolower($sigAlg), 'sha1') or str_contains(strtolower($sigAlg), 'md5')) {
            $warnings[] = [
                'severity' => 'CRITICAL',
                'rule' => 'DEPRECATED_DIGEST_ALGORITHM',
                'message' => "Signature algorithm '{$sigAlg}' is vulnerable to collision attacks.",
            ];
        }

        return $warnings;
    }
}
