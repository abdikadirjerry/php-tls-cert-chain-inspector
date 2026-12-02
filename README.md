# CertVault — Stateless PHP 8 X.509 TLS Certificate & Chain Inspector (`php-tls-cert-chain-inspector`)

A zero-dependency, database-free **X.509 PEM Certificate Decoder, RSA/ECDSA Key Strength Auditor, and CA Signature Chain Verifier** built with pure PHP 8 (`openssl_*`).

## Running Locally
```bash
php -S 127.0.0.1:8095 -t public
```
Open `http://127.0.0.1:8095` in your browser, or run the CLI test suite:
```bash
php tests/test_x509.php
```
