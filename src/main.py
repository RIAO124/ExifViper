import argparse
import csv
import json
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Optional, Tuple
from PIL import ExifTags, Image
from pypdf import PdfReader, PdfWriter

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

FLAG_PATTERNS = re.compile(
    r"(?:picoCTF|THM|HTB|CTF|FLAG)\{[^\s\}]{3,120}\}",
    re.IGNORECASE,
)
ASCII_STRINGS_REGEX = re.compile(rb"[\x20-\x7E]{6,}")
SUPPORTED_EXTENSIONS = {".jpg", ".jpeg", ".png", ".webp", ".tiff", ".pdf"}

MAGIC_SIGNATURES: List[Tuple[bytes, str, Tuple[str, ...]]] = [
    (b"\xff\xd8\xff", "JPEG", (".jpg", ".jpeg")),
    (b"\x89PNG\r\n\x1a\n", "PNG", (".png",)),
    (b"GIF87a", "GIF", (".gif",)),
    (b"GIF89a", "GIF", (".gif",)),
    (b"%PDF-", "PDF", (".pdf",)),
    (b"PK\x03\x04", "ZIP/Archive", (".zip", ".docx", ".xlsx", ".apk", ".jar")),
    (b"II*\x00", "TIFF (LE)", (".tif", ".tiff")),
    (b"MM\x00*", "TIFF (BE)", (".tif", ".tiff")),
    (b"\x7fELF", "ELF Binary", ("", ".elf", ".bin")),
    (b"MZ", "Windows PE/EXE", (".exe", ".dll")),
]


def detect_magic_bytes(file_path: Path) -> Dict[str, Any]:
    """Inspect file header bytes and compare actual signature against file extension."""
    with open(file_path, "rb") as f:
        header = f.read(16)

    ext = file_path.suffix.lower()
    detected_type = "UNKNOWN"
    expected_exts: Tuple[str, ...] = ()

    if header.startswith(b"RIFF") and len(header) >= 12 and header[8:12] == b"WEBP":
        detected_type = "WEBP"
        expected_exts = (".webp",)
    else:
        for sig, label, valid_exts in MAGIC_SIGNATURES:
            if header.startswith(sig):
                detected_type = label
                expected_exts = valid_exts
                break

    mismatch = bool(detected_type != "UNKNOWN" and ext not in expected_exts)
    return {
        "extension": ext or "(none)",
        "detected_type": detected_type,
        "header_hex": header[:8].hex().upper(),
        "mismatch": mismatch,
    }


def _rational_to_float(val: Any) -> float:
    try:
        return float(val)
    except (TypeError, ValueError):
        if hasattr(val, "numerator") and hasattr(val, "denominator") and val.denominator:
            return val.numerator / val.denominator
        return 0.0


def _convert_gps_to_decimal(gps_info: Dict[int, Any]) -> Optional[Tuple[float, float]]:
    gps_decoded = {ExifTags.GPSTAGS.get(k, k): v for k, v in gps_info.items()}
    lat = gps_decoded.get("GPSLatitude")
    lat_ref = gps_decoded.get("GPSLatitudeRef")
    lon = gps_decoded.get("GPSLongitude")
    lon_ref = gps_decoded.get("GPSLongitudeRef")

    if not (lat and lat_ref and lon and lon_ref) or len(lat) < 3 or len(lon) < 3:
        return None

    lat_deg = _rational_to_float(lat[0]) + _rational_to_float(lat[1]) / 60.0 + _rational_to_float(lat[2]) / 3600.0
    lon_deg = _rational_to_float(lon[0]) + _rational_to_float(lon[1]) / 60.0 + _rational_to_float(lon[2]) / 3600.0

    if str(lat_ref).upper() == "S":
        lat_deg = -lat_deg
    if str(lon_ref).upper() == "W":
        lon_deg = -lon_deg

    return round(lat_deg, 6), round(lon_deg, 6)


def scan_raw_strings_for_flags(file_path: Path) -> List[str]:
    raw_bytes = file_path.read_bytes()
    matches = set()
    for chunk in ASCII_STRINGS_REGEX.findall(raw_bytes):
        decoded = chunk.decode("ascii", errors="ignore")
        for flag in FLAG_PATTERNS.findall(decoded):
            matches.add(flag)
    return sorted(matches)


def inspect_image(file_path: Path) -> Dict[str, Any]:
    meta: Dict[str, Any] = {}
    gps_coords: Optional[Tuple[float, float]] = None

    with Image.open(file_path) as img:
        meta["Format"] = img.format
        meta["Mode"] = img.mode
        meta["Dimensions"] = f"{img.width}x{img.height}"

        for k, v in img.info.items():
            if k not in ("icc_profile", "exif"):
                meta[f"Info:{k}"] = str(v)

        exif_data = img.getexif()
        if exif_data:
            for tag_id, value in exif_data.items():
                tag_name = ExifTags.TAGS.get(tag_id, f"Tag_{tag_id}")
                if tag_name == "GPSInfo":
                    gps_ifd = exif_data.get_ifd(tag_id)
                    gps_coords = _convert_gps_to_decimal(gps_ifd)
                else:
                    if isinstance(value, bytes):
                        value = value.decode("utf-8", errors="replace").strip("\x00")
                    meta[tag_name] = str(value)

    result: Dict[str, Any] = {"file": str(file_path), "type": "image", "metadata": meta}
    if gps_coords:
        result["gps"] = {
            "latitude": gps_coords[0],
            "longitude": gps_coords[1],
            "maps_url": f"https://www.google.com/maps?q={gps_coords[0]},{gps_coords[1]}",
        }
    return result


def inspect_pdf(file_path: Path) -> Dict[str, Any]:
    reader = PdfReader(str(file_path))
    meta: Dict[str, Any] = {"Pages": len(reader.pages)}
    if reader.metadata:
        for key, value in reader.metadata.items():
            clean_key = key.lstrip("/")
            meta[clean_key] = str(value)
    return {"file": str(file_path), "type": "pdf", "metadata": meta}


def clean_image(file_path: Path, output_path: Path) -> None:
    with Image.open(file_path) as img:
        clean_copy = Image.new(img.mode, img.size)
        clean_copy.putdata(list(img.getdata()))
        clean_copy.save(output_path, format=img.format)


def clean_pdf(file_path: Path, output_path: Path) -> None:
    reader = PdfReader(str(file_path))
    writer = PdfWriter()
    for page in reader.pages:
        writer.add_page(page)
    writer.add_metadata({})
    with open(output_path, "wb") as f:
        writer.write(f)


def analyze_single_file(target: Path, do_clean: bool = False, custom_output: Optional[str] = None) -> Dict[str, Any]:
    magic = detect_magic_bytes(target)
    ext = target.suffix.lower()
    detected = magic["detected_type"]

    try:
        if detected == "PDF" or (detected == "UNKNOWN" and ext == ".pdf"):
            report = inspect_pdf(target)
        elif detected in ("JPEG", "PNG", "GIF", "WEBP", "TIFF (LE)", "TIFF (BE)") or ext in (".jpg", ".jpeg", ".png", ".webp", ".tiff"):
            report = inspect_image(target)
        else:
            report = {"file": str(target), "type": "binary/other", "metadata": {}}
    except Exception as exc:
        report = {"file": str(target), "type": "unreadable", "metadata": {"ParseError": str(exc)}}

    report["magic_bytes"] = magic
    flags = scan_raw_strings_for_flags(target)
    if flags:
        report["ctf_flags_detected"] = flags

    if do_clean and report["type"] in ("image", "pdf"):
        out_file = Path(custom_output) if custom_output else target.with_name(f"{target.stem}_clean{target.suffix}")
        if report["type"] == "image":
            clean_image(target, out_file)
        else:
            clean_pdf(target, out_file)
        report["sanitized_copy"] = str(out_file)

    return report


def export_reports_csv(results: List[Dict[str, Any]], csv_path: Path) -> None:
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = ["file", "extension", "detected_type", "signature_mismatch", "gps_coords", "ctf_flags", "key_metadata"]
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for item in results:
            magic = item.get("magic_bytes", {})
            gps = item.get("gps")
            gps_str = f"{gps['latitude']}, {gps['longitude']}" if gps else ""
            flags_str = "; ".join(item.get("ctf_flags_detected", []))
            meta = item.get("metadata", {})
            highlights = [f"{k}={v}" for k, v in meta.items() if k not in ("Format", "Mode", "Dimensions", "Pages")]
            writer.writerow({
                "file": item.get("file", ""),
                "extension": magic.get("extension", ""),
                "detected_type": magic.get("detected_type", ""),
                "signature_mismatch": magic.get("mismatch", False),
                "gps_coords": gps_str,
                "ctf_flags": flags_str,
                "key_metadata": " | ".join(highlights[:6]),
            })


def export_reports_markdown(results: List[Dict[str, Any]], md_path: Path) -> None:
    md_path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# ExifViper Batch Inspection Report",
        "",
        f"- **Total Files Scanned:** {len(results)}",
        "",
        "| File | Ext | Real Signature | Mismatch | GPS | CTF Flags | Notable Metadata |",
        "|---|---|---|---|---|---|---|",
    ]
    for item in results:
        magic = item.get("magic_bytes", {})
        mismatch_str = "YES" if magic.get("mismatch") else "No"
        gps = item.get("gps")
        gps_str = f"[{gps['latitude']}, {gps['longitude']}]({gps['maps_url']})" if gps else "-"
        flags = item.get("ctf_flags_detected", [])
        flags_str = ", ".join(f"`{fl}`" for fl in flags) if flags else "-"
        meta = item.get("metadata", {})
        highlights = [f"{k}: {v}" for k, v in meta.items() if k not in ("Format", "Mode", "Dimensions", "Pages")]
        meta_str = "; ".join(highlights[:4]) if highlights else "-"
        lines.append(
            f"| `{item.get('file')}` | `{magic.get('extension')}` | `{magic.get('detected_type')}` | **{mismatch_str}** | {gps_str} | {flags_str} | {meta_str} |"
        )
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _print_single_report(report: Dict[str, Any]) -> None:
    magic = report["magic_bytes"]
    print(f"\n[+] Target: {report['file']} ({report['type'].upper()})")
    print("-" * 60)
    print(f"  Magic Signature       : {magic['detected_type']} (Hex: {magic['header_hex']})")
    if magic["mismatch"]:
        print(f"  [!] SIGNATURE MISMATCH: Extension '{magic['extension']}' does not match '{magic['detected_type']}'")
    for k, v in report["metadata"].items():
        print(f"  {k:<22}: {v}")

    if "gps" in report:
        print("-" * 60)
        print(f"  [!] GPS Coordinates   : {report['gps']['latitude']}, {report['gps']['longitude']}")
        print(f"  [!] Google Maps       : {report['gps']['maps_url']}")

    if "ctf_flags_detected" in report:
        print("-" * 60)
        for flag in report["ctf_flags_detected"]:
            print(f"  [!] CTF Flag Found    : {flag}")

    if "sanitized_copy" in report:
        print("-" * 60)
        print(f"  [+] Clean file saved  : {report['sanitized_copy']}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="ExifViper - Metadata Inspector, Magic Bytes Verifier, CTF Flag Hunter & OPSEC Stripper"
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-f", "--file", help="Target image or .pdf file")
    group.add_argument("-d", "--dir", help="Target directory for batch scanning")
    parser.add_argument("--recursive", action="store_true", help="Scan subdirectories recursively when using --dir")
    parser.add_argument("--clean", action="store_true", help="Strip all metadata and save sanitized copies")
    parser.add_argument("-o", "--output", help="Custom output path for --clean (single file mode)")
    parser.add_argument("--export-csv", help="Export batch or single results to a CSV file")
    parser.add_argument("--export-md", help="Export batch or single results to a Markdown report")
    parser.add_argument("--json", action="store_true", help="Print output as JSON")
    args = parser.parse_args()

    results: List[Dict[str, Any]] = []

    if args.file:
        target = Path(args.file)
        if not target.is_file():
            raise FileNotFoundError(f"File not found: {target}")
        results.append(analyze_single_file(target, do_clean=args.clean, custom_output=args.output))
    else:
        folder = Path(args.dir)
        if not folder.is_dir():
            raise NotADirectoryError(f"Directory not found: {folder}")
        iterator = folder.rglob("*") if args.recursive else folder.glob("*")
        targets = sorted(
            p for p in iterator if p.is_file() and p.suffix.lower() in SUPPORTED_EXTENSIONS and "_clean" not in p.stem
        )
        for item in targets:
            results.append(analyze_single_file(item, do_clean=args.clean))

    if args.export_csv:
        export_reports_csv(results, Path(args.export_csv))
    if args.export_md:
        export_reports_markdown(results, Path(args.export_md))

    if args.json:
        payload = results[0] if (args.file and len(results) == 1) else results
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return

    for rep in results:
        _print_single_report(rep)

    if args.dir:
        print("=" * 60)
        mismatches = sum(1 for r in results if r.get("magic_bytes", {}).get("mismatch"))
        flagged = sum(1 for r in results if r.get("ctf_flags_detected"))
        print(f"[+] Batch Summary: {len(results)} file(s) scanned | {mismatches} signature mismatch(es) | {flagged} file(s) with CTF flags")
    if args.export_csv:
        print(f"[+] CSV exported to: {args.export_csv}")
    if args.export_md:
        print(f"[+] Markdown exported to: {args.export_md}")
    print()


if __name__ == "__main__":
    main()
