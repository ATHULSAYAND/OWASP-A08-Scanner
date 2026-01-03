# OWASP A08: Software and Data Integrity Failures Scanner

Security testing tool for detecting integrity vulnerabilities, insecure deserialization, and unsigned updates (OWASP Top 10 - A08).

## Features

- 🔓 **Insecure Deserialization** - PHP, Python, Java, .NET
- ✅ **Integrity Checks** - Missing file checksums and hashes
- 📦 **Unsigned Updates** - Detects update endpoints without signatures
- 🔧 **CI/CD Exposure** - Exposed pipeline configurations
- 📚 **Dependency Confusion** - Package file exposure
- 🎫 **JWT Security** - Weak algorithms and unsigned tokens
- 🍪 **Cookie Integrity** - Unsigned session cookies
- 🔐 **SRI Headers** - Subresource Integrity validation

## Installation
```bash
git clone https://github.com/ATHULSAYAND/OWASP-A08-Scanner.git
cd OWASP-A08-Scanner
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Usage
```bash
# Basic scan
python3 a08_scanner.py -u https://example.com

# With report
python3 a08_scanner.py -u https://example.com -o report.json

# Verbose
python3 a08_scanner.py -u https://example.com -v
```

## Part of OWASP Top 10 Series

- ✅ A01: Broken Access Control
- ✅ A02: Cryptographic Failures
- ✅ A03: Injection
- ✅ A04: Insecure Design
- ⏳ A05-A07
- ✅ A08: Software & Data Integrity Failures (this tool)
- ⏳ A09-A10

## License

MIT License

## Author

OWASP Top 10 Security Tools Series by ATHULSAYAND
