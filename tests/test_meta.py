from pathlib import Path
import shutil
import tempfile
import unittest
from src.main import (
    analyze_single_file,
    clean_image,
    detect_magic_bytes,
    export_reports_csv,
    export_reports_markdown,
    inspect_image,
    scan_raw_strings_for_flags,
)


class TestExifViper(unittest.TestCase):
    def test_sample_ctf_png_detection_and_cleaning(self):
        sample = Path("samples/ctf_sample.png")
        self.assertTrue(sample.is_file())

        report = inspect_image(sample)
        self.assertEqual(report["metadata"].get("Info:Comment"), "picoCTF{m3t4d4t4_h1dd3n_1n_png}")

        flags = scan_raw_strings_for_flags(sample)
        self.assertIn("picoCTF{m3t4d4t4_h1dd3n_1n_png}", flags)

        with tempfile.TemporaryDirectory() as tmpdir:
            cleaned = Path(tmpdir) / "cleaned.png"
            clean_image(sample, cleaned)
            clean_report = inspect_image(cleaned)
            self.assertNotIn("Info:Comment", clean_report["metadata"])
            self.assertEqual(scan_raw_strings_for_flags(cleaned), [])

    def test_magic_bytes_mismatch_detection(self):
        sample = Path("samples/ctf_sample.png")
        with tempfile.TemporaryDirectory() as tmpdir:
            disguised = Path(tmpdir) / "fake_photo.jpg"
            shutil.copyfile(sample, disguised)
            magic = detect_magic_bytes(disguised)
            self.assertEqual(magic["detected_type"], "PNG")
            self.assertTrue(magic["mismatch"])

    def test_batch_exports(self):
        sample = Path("samples/ctf_sample.png")
        res = [analyze_single_file(sample)]
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_out = Path(tmpdir) / "report.csv"
            md_out = Path(tmpdir) / "report.md"
            export_reports_csv(res, csv_out)
            export_reports_markdown(res, md_out)
            self.assertTrue(csv_out.is_file())
            self.assertTrue(md_out.is_file())
            self.assertIn("picoCTF{m3t4d4t4_h1dd3n_1n_png}", md_out.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
