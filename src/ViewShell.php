<?php

declare(strict_types=1);

namespace TlsVaultStudio;

final class ViewShell
{
    public static function esc(string $text): string
    {
        return htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    /**
     * @param array<string, mixed> $certInfo
     * @param array{verified: bool, status: string, detail: string} $chainResult
     */
    public static function render(string $activeTab, array$certInfo, array $chainResult, string$innerHtml): string
    {
        $tabs = [ 'decoder' => 'X.509 PEM Decoder', 'chain' => 'CA Chain & Signature Verifier', 'api' => 'Stateless JSON PKI API', ];$nav = '';
        foreach ($tabs as$slug => $label) {$cls = $slug ===$activeTab ? 'active' : '';
            $nav .= '<a href="/?tab=' . $slug . '" class="' . $cls . '">' . self::esc($label) . '</a>';
        }

        $valid = (bool) ($certInfo['valid'] ?? false);
        $days =$valid ? (int) $certInfo['days_remaining'] . ' days' : 'ERR';$keySpec = $valid ? $certInfo['key_algorithm'] . '-' . $certInfo['key_bits'] : 'ERR';$sigAlg = $valid ? (string) $certInfo['signature_algorithm'] : 'ERR';

        return '<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>CertVault // Stateless PHP 8 X.509 TLS Certificate &amp; Chain Auditor</title>
  <link rel="stylesheet" href="/assets/tlsvault.css" />
</head>
<body>
  <header class="topbar">
    <div class="brand">CERT<span>VAULT</span> // X.509 TLS CERTIFICATE &amp; PKI CHAIN INSPECTOR</div>
    <nav class="nav-tabs">' . $nav . '</nav>
  </header>
  <main class="container">
    <section class="kpi-grid">
      <div class="card">
        <div class="kpi-label">Remaining Validity Window</div>
        <div class="kpi-val emerald">' . self::esc($days) . '</div>
      </div>
      <div class="card">
        <div class="kpi-label">Public Key Algorithm</div>
        <div class="kpi-val sapphire">' . self::esc($keySpec) . '</div>
      </div>
      <div class="card">
        <div class="kpi-label">Signature Digest</div>
        <div class="kpi-val gold">' . self::esc($sigAlg) . '</div>
      </div>
      <div class="card">
        <div class="kpi-label">CA Trust Chain Status</div>
        <div class="kpi-val ' . ($chainResult['verified'] ? 'emerald' : 'crimson') . '" style="font-size:1rem; margin-top:0.45rem;">' . self::esc($chainResult['status']) . '</div>
      </div>
    </section>
    ' . $innerHtml . '
  </main>
</body>
</html>';
    }
}
