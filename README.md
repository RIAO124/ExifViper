# ExifViper — Metadata Inspector, Magic Bytes Verifier, CTF Flag Hunter & OPSEC Stripper

A lightweight Python CLI utility built for **CTF Forensics / OSINT challenges** and **personal OPSEC hygiene**. ExifViper inspects images and PDFs individually or in batch directories, verifies true file signatures via magic bytes, decodes embedded GPS coordinates into map links, hunts for CTF flag patterns in binary strings, strips identifying metadata, and exports findings to CSV or Markdown.

## Features

- **Multi-Format Metadata Extraction:** Inspects `.jpg`, `.jpeg`, `.png`, `.webp`, `.tiff`, and `.pdf` files (`Make`, `Model`, `Software`, `Author`, `UserComment`, PNG text chunks).
- **Magic Bytes & Extension Mismatch Detection:** Reads file header signatures (`JPEG`, `PNG`, `GIF`, `WEBP`, `TIFF`, `PDF`, `ZIP`, `ELF`, `PE/EXE`) and flags disguised files (e.g., a `.png` or `.zip` renamed to `.jpg`).
- **Automatic GPS Decoding:** Converts raw EXIF DMS GPS coordinates into decimal latitude/longitude and generates a direct Google Maps lookup URL.
- **CTF Flag Pattern Scanner:** Scans printable ASCII strings across binary payloads for common flag formats (`picoCTF{...}`, `THM{...}`, `HTB{...}`, `CTF{...}`, `FLAG{...}`).
- **Batch Directory Scanning (`-d / --dir`):** Scans entire folders (with optional `--recursive` traversal) to quickly triage large CTF artifact archives.
- **Batch Reporting (`--export-csv` / `--export-md`):** Exports structured CSV spreadsheets or Markdown summary tables across all scanned files.
- **OPSEC Metadata Sanitization (`--clean`):** Creates sanitized copies of images or PDFs with all EXIF, author, and software metadata removed before sharing online.

## Project Structure

```text
ExifViper/
├── .gitignore
├── requirements.txt
├── README.md
├── reports/
│   └── .gitkeep
├── samples/
│   └── ctf_sample.png    # Sample PNG containing an embedded CTF flag chunk
├── src/
│   ├── __init__.py
│   └── main.py           # CLI entry point, magic bytes checker, parsers, batch exporter & cleaner
└── tests/
    ├── __init__.py
    └── test_meta.py      # Unit tests for flag extraction, signature mismatch, exports & cleaning
```

## Installation

```bash
git clone [https://github.com/](https://github.com/)<your-username>/ExifViper.git
cd ExifViper
python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux/macOS:
source .venv/bin/activate

pip install -r requirements.txt
```

## Usage

```bash
# Inspect a single image or PDF + verify magic bytes & scan for CTF flags
python -m src.main -f samples/ctf_sample.png

# Batch scan an entire directory (add --recursive for subfolders) and export CSV/Markdown
python -m src.main -d samples/ --export-csv reports/findings.csv --export-md reports/findings.md

# Strip all sensitive metadata and save a clean copy
python -m src.main -f samples/ctf_sample.png --clean

# Output structured JSON
python -m src.main -f samples/ctf_sample.png --json

# Run unit tests
python -m unittest discover -s tests
```

## Sample Output

```text
[+] Target: samples/ctf_sample.png (IMAGE)
------------------------------------------------------------
  Magic Signature       : PNG (Hex: 89504E470D0A1A0A)
  Format                : PNG
  Mode                  : RGB
  Dimensions            : 16x16
  Info:Comment          : picoCTF{m3t4d4t4_h1dd3n_1n_png}
  Info:Author           : Unknown_Operative
------------------------------------------------------------
  [!] CTF Flag Found    : picoCTF{m3t4d4t4_h1dd3n_1n_png}
```

## Development Workflow & AI Assistance

This project was designed, tested, and validated manually against synthetic CTF artifacts and real image/PDF samples. AI developer tools were used during implementation to accelerate boilerplate scaffolding and edge-case parsing, while all metadata extraction, signature verification, sanitization logic, and unit tests were reviewed and verified by the author.

## Disclaimer
Intended strictly for educational use, authorized CTF competitions, and personal privacy protection.
