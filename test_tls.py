import socket, ssl, sys
host = "google.com"
try:
    sock = socket.create_connection((host, 443), timeout=6)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ss = ctx.wrap_socket(sock, server_hostname=host)
    print("Connected:", host, "TLS:", ss.version(), "Cipher:", ss.cipher())
    ss.close()
except Exception as e:
    print("Error:", type(e).__name__, e)
