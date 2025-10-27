import socket, ssl, traceback, sys
host = "rc4.badssl.com"
port = 443
TO = 6

print("Resolving...", flush=True)
try:
    ip = socket.gethostbyname(host)
    print("Resolved:", ip, flush=True)
except Exception as e:
    print("DNS error:", e, flush=True)
    sys.exit(1)

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

try:
    print("Connecting TCP...", flush=True)
    sock = socket.create_connection((host, port), timeout=TO)
    sock.settimeout(TO)
    print("TCP connected, starting TLS handshake...", flush=True)
    ss = ctx.wrap_socket(sock, server_hostname=host)
    print("Handshake OK: TLS:", ss.version(), "Cipher:", ss.cipher(), flush=True)
    ss.close()
except Exception as e:
    print("Handshake/connection error:", type(e).__name__, e, flush=True)
    traceback.print_exc()