#!/usr/bin/env python3
"""
crypto_scanner.py - CSV + JSON output, timezone-aware datetimes

Usage:
    python crypto_scanner.py hosts.txt crypto_report.csv

Outputs:
    - CSV (requested filename)
    - crypto_report.json (same folder)
Notes:
    - Use responsibly. Only scan hosts you own or public test domains.
"""
import csv, socket, ssl, time, tempfile, os, json
from datetime import datetime, timezone

CONNECT_TIMEOUT = 4
POLITE_DELAY = 0.3

def fetch_certificate(host, port=443):
    try:
        pem = ssl.get_server_certificate((host, port))
        return pem
    except Exception:
        return None

def parse_cert_expiry(pem):
    """Parse cert PEM string and return (notAfter_str, days_left) or (None,None)."""
    if not pem:
        return None, None
    tf = None
    try:
        tf = tempfile.NamedTemporaryFile(delete=False, suffix=".pem")
        tf.write(pem.encode("utf-8"))
        tf.close()
        cert = ssl._ssl._test_decode_cert(tf.name)
        notAfter = cert.get("notAfter")
        if notAfter:
            # Try parsing: first with timezone, then fallback
            for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
                try:
                    exp = datetime.strptime(notAfter, fmt)
                    exp = exp.replace(tzinfo=timezone.utc)
                    now = datetime.now(timezone.utc)
                    days_left = (exp - now).days
                    return notAfter, days_left
                except Exception:
                    continue
            return notAfter, None
    except Exception:
        return None, None
    finally:
        if tf:
            try:
                os.unlink(tf.name)
            except Exception:
                pass
    return None, None

def check_host(hostname):
    res = {
        "host": hostname,
        "ip": "",
        "tls_version": "",
        "cipher": "",
        "cipher_bits": "",
        "cert_notAfter": "",
        "cert_days_left": "",
        "is_weak": False,
        "notes": "",
        "security_grade": ""
    }

    # DNS lookup
    try:
        ip = socket.gethostbyname(hostname)
        res["ip"] = ip
    except Exception as e:
        res["notes"] = f"DNS failure: {e}"
        res["is_weak"] = True
        return res

    # TLS attempt
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    try:
        sock = socket.create_connection((hostname, 443), timeout=CONNECT_TIMEOUT)
    except Exception as e:
        res["notes"] = f"TCP connect fail: {e}"
        res["is_weak"] = True
        return res

    try:
        ssock = ctx.wrap_socket(sock, server_hostname=hostname)
    except Exception as e:
        res["notes"] = f"TLS handshake fail: {e}"
        res["is_weak"] = True
        try: sock.close()
        except Exception: pass
        return res

    try:
        res["tls_version"] = ssock.version() or "unknown"
        cipher = ssock.cipher()
        if cipher:
            res["cipher"], _, bits = cipher
            res["cipher_bits"] = bits
    finally:
        try: ssock.close()
        except Exception: pass

    pem = fetch_certificate(hostname)
    if pem:
        notAfter, days_left = parse_cert_expiry(pem)
        res["cert_notAfter"] = notAfter or ""
        res["cert_days_left"] = days_left if days_left is not None else ""
        if days_left is not None and days_left < 0:
            res["is_weak"] = True
            res["notes"] = "Certificate expired"
        else:
            res["notes"] = "Cert OK"
    else:
        res["notes"] = "No certificate returned"
        res["is_weak"] = True

    # Weak checks
    if "RC4" in res["cipher"]:
        res["is_weak"] = True
        res["notes"] = "Uses RC4 (insecure cipher)"

    if res["tls_version"] in ["TLSv1", "TLSv1.1"]:
        res["is_weak"] = True
        res["notes"] = "Outdated TLS (upgrade to TLS 1.2/1.3)"
        
    # --- Security Grading ---
    grade = "A"  # default best score

    # Immediate failures
    if "expired" in res["notes"].lower() or (res["cert_days_left"] != "" and res["cert_days_left"] < 0):
        grade = "F"
    elif "RC4" in res["cipher"]:
        grade = "F"
    elif res["tls_version"] in ["TLSv1", "TLSv1.1"]:
        grade = "F"

    # Certificate expires soon (<30 days) = D
    elif isinstance(res["cert_days_left"], int) and res["cert_days_left"] < 30:
        grade = "D"

    # Weak cipher < 256 bits = C
    elif res["cipher_bits"] and res["cipher_bits"] < 256:
        grade = "C"

    # TLS 1.2 + strong cipher = B
    elif res["tls_version"] == "TLSv1.2" and res["cipher_bits"] == 256:
        grade = "B"

    res["security_grade"] = grade
    
    return res

def main():
    import sys
    if len(sys.argv) != 3:
        print("Usage: python crypto_scanner.py hosts.txt output.csv")
        return

    infile, outfile = sys.argv[1], sys.argv[2]

    with open(infile) as f:
        hosts = [x.strip() for x in f if x.strip()]

    print(f"Scanning {len(hosts)} hosts...\n")
    results = []

    for i, host in enumerate(hosts, 1):
        print(f"[{i}/{len(hosts)}] {host}")
        results.append(check_host(host))
        time.sleep(POLITE_DELAY)

    # Write CSV
    with open(outfile, "w", newline="") as f:
        if results:
            w = csv.DictWriter(f, fieldnames=results[0].keys())
            w.writeheader()
            w.writerows(results)

    # Write JSON
    json_out = os.path.splitext(outfile)[0] + ".json"
    with open(json_out, "w", encoding="utf-8") as jf:
        json.dump(results, jf, indent=2, ensure_ascii=False)

    print(f"\n✅ Done.\nCSV:  {outfile}\nJSON: {json_out}")

if __name__ == "__main__":
    main()