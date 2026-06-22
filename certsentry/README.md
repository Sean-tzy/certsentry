# 🛡️ CertSentry

An **SSL/TLS certificate & configuration inspector**. Given a host, it pulls the server cert and reports anything sysadmins or auditors care about — expiry, weak protocols, broken chains, self-signed certs.

## What it reports

- Certificate subject, issuer, and SANs (subject alternative names)
- Validity window + days remaining (color-coded: red <14 days)
- Negotiated TLS version & cipher
- Whether the chain validates against the system trust store
- Self-signed detection
- Which TLS protocol versions the server still accepts (flags **TLSv1** and **TLSv1.1** as weak)

## Install

```bash
git clone https://github.com/YOUR_USERNAME/certsentry.git
cd certsentry
python certsentry.py github.com
```

Pure Python — no dependencies.

## Usage

```bash
# Default port 443
python certsentry.py github.com

# Custom port (e.g. SMTP-over-TLS, IMAPS)
python certsentry.py mail.example.com -p 993

# Skip the TLS-version probing
python certsentry.py example.com --no-probe
```

## Example output

```
=== CertSentry ===
Target: github.com:443

Certificate
  Subject    : CN=github.com
  Issuer     : C=US, O=DigiCert Inc, CN=DigiCert TLS Hybrid ECC SHA384 2020 CA1
  Valid from : 2025-02-05T00:00:00+00:00
  Valid to   : 2026-02-05T23:59:59+00:00
  Status     : 228 days remaining
  SANs       : github.com, www.github.com

Active connection
  Negotiated : TLSv1.3
  Cipher     : TLS_AES_128_GCM_SHA256  (128 bits)

Chain verification
  Chain + hostname verified against system trust store.

TLS protocol support
  TLSv1     not offered
  TLSv1.1   not offered
  TLSv1.2   ok
  TLSv1.3   ok
```

## Why this matters

- **Expiring certs** cause outages, browser warnings, lost trust.
- **TLSv1 / TLSv1.1** are deprecated by every major standard (PCI-DSS, NIST SP 800-52r2). Servers still offering them are an audit finding.
- **Broken chains** mean clients without your intermediate CA preinstalled (mobile apps, old browsers) silently fail.

## License

MIT
