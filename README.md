\# Crypto Scanner 🔐

A simple Python tool that scans hosts for TLS/SSL configuration details, including certificate expiration, supported protocol version, and cipher strength.  

This project was created as part of my ongoing learning in cybersecurity and network security fundamentals.



---



\## ✨ Features

\- Checks TLS version used by the server

\- Identifies the negotiated cipher and key size

\- Extracts the certificate expiration date

\- Automatically resolves hostnames to IP addresses

\- Outputs results into a clean, sortable CSV report



This helps quickly spot:

\- ❌ Weak ciphers

\- ❌ Outdated TLS versions (ex: TLS 1.0 / 1.1)

\- ⚠️ Soon-to-expire certificates

\- ✅ Secure configurations



---



\## 🧠 Why I Built This

I created this tool while learning about:

\- TLS handshakes

\- Certificate validation

\- Cipher suites

\- Secure server configuration



It helped me understand how secure connections work in real-world networks instead of just reading theory.



---



\## 🚀 How to Use



\### 1. Install Requirements

```bash

pip install cryptography



👤 Author

Created by: John Fregeau

Cybersecurity learner - currently studying network fundamentals, secure communications, and systems hardening.

