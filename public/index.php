<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/autoload.php';

use TlsVaultStudio\ViewPanels;
use TlsVaultStudio\ViewShell;
use TlsVaultStudio\X509Inspector;

$uriPath = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';

if ($uriPath === '/assets/tlsvault.css') {
    header('Content-Type: text/css; charset=utf-8');
    readfile(__DIR__ . '/assets/tlsvault.css');
    exit;
}

$sampleChain = X509Inspector::generateSampleChain();
$tab = (string) ($_GET['tab'] ?? 'decoder');
$leafPem = (string) ($_POST['leaf_pem'] ?? $sampleChain['leaf_pem']);$rootPem = (string) ($_POST['root_pem'] ?? $sampleChain['root_pem']);

$certInfo = X509Inspector::inspectPem($leafPem);$chainResult = X509Inspector::verifyChain($leafPem,$rootPem);

$jsonPayload = (string) json_encode([
    'certificate_inspection' => $certInfo,
    'chain_verification' => $chainResult,
], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);

if ($uriPath === '/api/x509') {
    header('Content-Type: application/json; charset=utf-8');
    echo $jsonPayload;
    exit;
}

if ($tab === 'chain') {
    $body = ViewPanels::renderChainTab($leafPem, $rootPem,$chainResult);
} elseif ($tab === 'api') {
    $body = ViewPanels::renderApiTab($jsonPayload);
} else {
    $tab = 'decoder';$body = ViewPanels::renderDecoderTab($leafPem,$certInfo);
}

header('Content-Type: text/html; charset=utf-8');
echo ViewShell::render($tab,$certInfo, $chainResult,$body);
