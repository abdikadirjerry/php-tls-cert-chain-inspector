<?php

declare(strict_types=1);

namespace TlsVaultStudio;

final class ViewPanels
{
    /**
     * @param array<string, mixed> $cert
     */
    public static function renderDecoderTab(string $leafPem, array$cert): string
    {
        if (!($cert['valid'] ?? false)) {
            $detailHtml = '<div class="pill pill-bad">' . ViewShell::esc((string) ($cert['error'] ?? 'Invalid PEM')) . '</div>';
        } else {
            $subjectCn = (string) ($cert['subject']['CN'] ?? 'N/A');
            $issuerCn = (string) ($cert['issuer']['CN'] ?? 'N/A');

            $warnHtml = '';
            foreach ((array) $cert['warnings'] as $w) {$warnHtml .= '<div style="background:#03060c; border-left:3px solid #f43f5e; padding:0.6rem 0.8rem; margin-bottom:0.5rem; font-size:0.8rem;">'
                    . '<strong class="crimson">[' . ViewShell::esc((string) $w['severity']) . ']</strong> '
                    . ViewShell::esc((string) $w['message']) . '</div>';
            }
            if ($warnHtml === '') {$warnHtml = '<div class="pill pill-ok" style="margin-bottom:0.85rem;">Zero X.509 expiry, key-size, or digest weaknesses detected.</div>';
            }

            $detailHtml =$warnHtml . '<table class="pki-table"><tbody>
              <tr><td>Subject Common Name (CN)</td><td class="sapphire">' . ViewShell::esc($subjectCn) . '</td></tr>
              <tr><td>Issuer Common Name (CN)</td><td class="gold">' . ViewShell::esc($issuerCn) . '</td></tr>
              <tr><td>Subject Alt Names (SAN)</td><td>' . ViewShell::esc((string) $cert['san']) . '</td></tr>
              <tr><td>Not Before (UTC)</td><td>' . ViewShell::esc((string) $cert['valid_from_utc']) . '</td></tr>
              <tr><td>Not After (UTC)</td><td class="emerald">' . ViewShell::esc((string) $cert['valid_to_utc']) . '</td></tr>
              <tr><td>Public Key Spec</td><td>' . ViewShell::esc($cert['key_algorithm'] . ' ' .$cert['key_bits'] . '-bit') . '</td></tr>
              <tr><td>SHA-256 Fingerprint</td><td style="font-size:0.72rem; color:#fbbf24;">' . ViewShell::esc((string) $cert['sha256_fingerprint']) . '</td></tr>
            </tbody></table>';
        }

        return '<div class="split-grid">
          <section class="card">
            <h2 style="font-size:1rem; margin-bottom:0.85rem;">PEM X.509 Certificate Input</h2>
            <form class="pki-form" method="POST" action="/?tab=decoder">
              <label>
                Leaf TLS Certificate (-----BEGIN CERTIFICATE-----)
                <textarea name="leaf_pem" rows="13" required>' . ViewShell::esc($leafPem) . '</textarea>
              </label>
              <button type="submit" class="btn-sapphire">Decode &amp; Audit X.509 Certificate</button>
            </form>
          </section>

          <section class="card">
            <h2 style="font-size:1rem; margin-bottom:0.85rem;">Parsed ASN.1 Fields &amp; Cryptographic Audit</h2>
            ' . $detailHtml . '
          </section>
        </div>';
    }

    /**
     * @param array{verified: bool, status: string, detail: string} $chainResult
     */
    public static function renderChainTab(string $leafPem, string $rootPem, array$chainResult): string
    {
        $badge =$chainResult['verified'] ? 'pill-ok' : 'pill-bad';
        return '<div class="split-grid">
          <section class="card">
            <h2 style="font-size:1rem; margin-bottom:0.85rem;">Leaf + Issuer Root CA Chain Verification</h2>
            <form class="pki-form" method="POST" action="/?tab=chain">
              <label>
                Leaf Server Certificate PEM
                <textarea name="leaf_pem" rows="6" required>' . ViewShell::esc($leafPem) . '</textarea>
              </label>
              <label>
                Intermediate / Root CA Certificate PEM
                <textarea name="root_pem" rows="6" required>' . ViewShell::esc($rootPem) . '</textarea>
              </label>
              <button type="submit" class="btn-sapphire">Verify Cryptographic Signature</button>
            </form>
          </section>

          <section class="card">
            <h2 style="font-size:1rem; margin-bottom:0.85rem;">OpenSSL Signature Verification Outcome</h2>
            <div style="margin-bottom:0.75rem;"><span class="pill ' . $badge . '">' . ViewShell::esc($chainResult['status']) . '</span></div>
            <p style="font-size:0.86rem; color:#cbd5e1;">' . ViewShell::esc($chainResult['detail']) . '</p>
          </section>
        </div>';
    }

    public static function renderApiTab(string $jsonPayload): string
    {
        return '<section class="card">
          <h2 style="font-size:1rem; margin-bottom:0.75rem;">Stateless JSON Inspection Endpoint (/api/x509)</h2>
          <pre style="background:#03060c; color:#fbbf24; padding:1rem; border-radius:8px; overflow-x:auto; font-size:0.8rem;">' . ViewShell::esc($jsonPayload) . '</pre>
        </section>';
    }
}
