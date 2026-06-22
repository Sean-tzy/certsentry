"""
CertSentry - SSL/TLS certificate & configuration inspector.

For a given host:port, fetches the server certificate and reports:
  - Subject, issuer, SANs
  - Validity window + days remaining
  - Supported TLS protocol versions (detects weak ones)
  - Self-signed / chain issues
"""

import argparse
import socket
import ssl
import sys
from datetime import datetime, timezone

class C:
    R = "\033[91m"; G = "\033[92m"; Y = "\033[93m"
    B = "\033[94m"; BOLD = "\033[1m"; END = "\033[0m"

# Protocols to probe individually. SSLv2/3 aren't exposed by modern Python ssl,
# but TLS 1.0/1.1 can still be probed where the OpenSSL build allows it.
PROBE_PROTOCOLS = [
    ("TLSv1",   ssl.TLSVersion.TLSv1,   True),   # weak
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1, True),   # weak
    ("TLSv1.2", ssl.TLSVersion.TLSv1_2, False),
    ("TLSv1.3", ssl.TLSVersion.TLSv1_3, False),
]


def parse_dt(s: str) -> datetime:
    # ssl returns dates like 'Aug 12 23:59:59 2026 GMT'
    return datetime.strptime(s, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)


def fetch_cert(host: str, port: int, timeout: float = 6):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # we want to inspect even bad certs
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            return ssock.getpeercert(), ssock.version(), ssock.cipher()


def verify_chain(host: str, port: int, timeout: float = 6):
    """Try a verified connection to detect chain / hostname issues."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True, None
    except ssl.SSLCertVerificationError as e:
        return False, str(e)
    except Exception as e:
        return False, f"{type(e).__name__}: {e}"


def probe_protocol(host: str, port: int, version, timeout: float = 4):
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = version
        ctx.maximum_version = version
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True
    except (ssl.SSLError, OSError, ValueError):
        return False


def fmt_name(name_tuples):
    return ", ".join("=".join(x) for pair in name_tuples for x in pair)


def main():
    ap = argparse.ArgumentParser(description="Inspect an SSL/TLS server's certificate.")
    ap.add_argument("host", help="Hostname or IP")
    ap.add_argument("-p", "--port", type=int, default=443)
    ap.add_argument("--no-probe", action="store_true", help="Skip TLS-version probing")
    args = ap.parse_args()

    print(f"\n{C.BOLD}=== CertSentry ==={C.END}")
    print(f"Target: {args.host}:{args.port}\n")

    try:
        cert, version, cipher = fetch_cert(args.host, args.port)
    except Exception as e:
        print(f"{C.R}Connection failed: {e}{C.END}")
        sys.exit(1)

    if not cert:
        print(f"{C.R}Server returned no certificate.{C.END}")
        sys.exit(2)

    subject = fmt_name(cert.get("subject", ()))
    issuer  = fmt_name(cert.get("issuer", ()))
    nb = parse_dt(cert["notBefore"])
    na = parse_dt(cert["notAfter"])
    now = datetime.now(timezone.utc)
    days_left = (na - now).days

    print(f"{C.BOLD}Certificate{C.END}")
    print(f"  Subject    : {subject}")
    print(f"  Issuer     : {issuer}")
    print(f"  Valid from : {nb.isoformat()}")
    print(f"  Valid to   : {na.isoformat()}")

    if days_left < 0:
        status = f"{C.R}EXPIRED {-days_left} days ago{C.END}"
    elif days_left < 14:
        status = f"{C.R}expires in {days_left} days{C.END}"
    elif days_left < 30:
        status = f"{C.Y}expires in {days_left} days{C.END}"
    else:
        status = f"{C.G}{days_left} days remaining{C.END}"
    print(f"  Status     : {status}")

    sans = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]
    if sans:
        print(f"  SANs       : {', '.join(sans[:8])}{' ...' if len(sans) > 8 else ''}")

    self_signed = subject == issuer
    if self_signed:
        print(f"  {C.Y}Self-signed certificate{C.END}")

    print(f"\n{C.BOLD}Active connection{C.END}")
    print(f"  Negotiated : {version}")
    print(f"  Cipher     : {cipher[0]}  ({cipher[2]} bits)")

    print(f"\n{C.BOLD}Chain verification{C.END}")
    ok, err = verify_chain(args.host, args.port)
    if ok:
        print(f"  {C.G}Chain + hostname verified against system trust store.{C.END}")
    else:
        print(f"  {C.R}Verification failed:{C.END} {err}")

    if not args.no_probe:
        print(f"\n{C.BOLD}TLS protocol support{C.END}")
        for name, ver, weak in PROBE_PROTOCOLS:
            try:
                supported = probe_protocol(args.host, args.port, ver)
            except Exception:
                supported = False
            mark = ""
            if supported and weak:
                mark = f"  {C.R}WEAK — should be disabled{C.END}"
            elif supported:
                mark = f"  {C.G}ok{C.END}"
            else:
                mark = f"  {C.B}not offered{C.END}"
            print(f"  {name:<8} {mark}")
    print()


if __name__ == "__main__":
    main()
