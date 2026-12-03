"""Synthetic archive/transport tests; no OCR/native code is executed."""
import base64
import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile
import unittest
from unittest.mock import Mock, patch

from tools import inspect_ocr_supply_chain as audit


class TestOCRSupplyChain(unittest.TestCase):
    def archive(self, entries=None, *, metadata=None, asset=b"safe fixture"):
        metadata = metadata or {"name": "fixture", "version": "1.0.0"}
        entries = entries if entries is not None else [
            ("package/package.json", json.dumps(metadata).encode(), tarfile.REGTYPE),
            ("package/asset.js", asset, tarfile.REGTYPE)]
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w") as archive:
            for name, body, kind in entries:
                info = tarfile.TarInfo(name)
                info.type = kind
                info.size = len(body) if kind == tarfile.REGTYPE else 0
                info.linkname = "package/asset.js" if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE) else ""
                archive.addfile(info, io.BytesIO(body) if kind == tarfile.REGTYPE else None)
        data = gzip.compress(stream.getvalue())
        package = {"name": "fixture", "version": "1.0.0", "notices": [],
                   "integrity": "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode(),
                   "files": {"asset.js": (len(asset), base64.b64encode(hashlib.sha256(asset).digest()).decode())}}
        return data, package

    def test_verified_regular_files_only(self):
        data, package = self.archive()
        selected, expanded, entries = audit.inspect_archive(data, package, audit.MAX_EXPANDED)
        self.assertEqual(set(selected), {"asset.js", "package.json"})
        self.assertEqual(entries, 2)
        self.assertLess(expanded, audit.MAX_EXPANDED)

    def test_hash_checked_before_gzip(self):
        with patch.object(audit.gzip, "GzipFile") as unzip:
            with self.assertRaises(ValueError):
                audit.inspect_archive(b"not gzip", {"integrity": "sha512-" + "A" * 88}, 10)
            unzip.assert_not_called()

    def test_wrong_algorithm(self):
        with self.assertRaises(ValueError):
            audit.verify_integrity(b"x", "sha256-AAAA")

    def test_expansion_bound(self):
        data, package = self.archive()
        with self.assertRaisesRegex(ValueError, "Resource limit"):
            audit.inspect_archive(data, package, 100)

    def test_unsafe_paths_and_special_entries(self):
        for name in ("../evil", "/package/evil", "package/../evil", "package/evil\\file", "other/file"):
            with self.subTest(path=name):
                data, package = self.archive([(name, b"x", tarfile.REGTYPE)])
                with self.assertRaisesRegex(ValueError, "Unsafe"):
                    audit.inspect_archive(data, package, audit.MAX_EXPANDED)
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE, tarfile.CHRTYPE):
            with self.subTest(kind=kind):
                data, package = self.archive([("package/asset.js", b"", kind)])
                with self.assertRaisesRegex(ValueError, "Unsafe"):
                    audit.inspect_archive(data, package, audit.MAX_EXPANDED)

    def test_duplicate_casefolded_paths(self):
        data, package = self.archive([("package/a", b"a", tarfile.REGTYPE), ("package/A", b"b", tarfile.REGTYPE)])
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            audit.inspect_archive(data, package, audit.MAX_EXPANDED)

    def test_missing_allowlist_file(self):
        data, package = self.archive([])
        with self.assertRaisesRegex(ValueError, "Missing"):
            audit.inspect_archive(data, package, audit.MAX_EXPANDED)

    def test_identity_and_catalog(self):
        for metadata in ({"name": "wrong", "version": "1.0.0"}, {"name": "fixture", "version": "2.0.0"}):
            data, package = self.archive(metadata=metadata)
            with self.assertRaisesRegex(ValueError, "identity"):
                audit.inspect_archive(data, package, audit.MAX_EXPANDED)
        for size, checksum in ((999, "unused"), (12, "wrong hash")):
            data, package = self.archive()
            package["files"]["asset.js"] = (size, checksum)
            with self.assertRaisesRegex(ValueError, "catalog"):
                audit.inspect_archive(data, package, audit.MAX_EXPANDED)

    def test_entry_limit(self):
        data, package = self.archive()
        with patch.object(audit, "MAX_ENTRIES", 1), self.assertRaisesRegex(ValueError, "entry limit"):
            audit.inspect_archive(data, package, audit.MAX_EXPANDED)

    def test_repository_cannot_be_quarantine(self):
        with self.assertRaisesRegex(ValueError, "outside"):
            audit.inspect(Path(audit.__file__).resolve().parents[1] / "assets" / "quarantine")

    def test_transport_rejections(self):
        for status, headers, chunks in ((302, {}, []), (200, {"Content-Encoding": "gzip"}, []),
                (200, {"Content-Length": "11"}, []), (200, {"Content-Length": "invalid"}, []),
                (200, {}, [b"x" * 11])):
            with self.subTest(status=status, headers=headers):
                response = Mock(status_code=status, headers=headers)
                response.iter_content.return_value = chunks
                manager = Mock()
                manager.__enter__ = Mock(return_value=response)
                manager.__exit__ = Mock(return_value=False)
                with patch.object(audit.requests, "get", return_value=manager) as get:
                    with self.assertRaises(ValueError):
                        audit.download("https://example.invalid/archive", maximum=10)
                    self.assertFalse(get.call_args.kwargs["allow_redirects"])
                    self.assertEqual(get.call_args.kwargs["timeout"], (5, 30))

    def test_transport_deadline(self):
        response = Mock(status_code=200, headers={})
        response.iter_content.return_value = [b"x"]
        manager = Mock(__enter__=Mock(return_value=response), __exit__=Mock(return_value=False))
        with patch.object(audit.requests, "get", return_value=manager), patch.object(audit.time, "monotonic", side_effect=[0, 121]):
            with self.assertRaisesRegex(ValueError, "budget"):
                audit.download("https://example.invalid/archive")

    def test_static_wasm_inspection_does_not_execute(self):
        wasm = b"\x00asm\x01\x00\x00\x00WebP decode failed"
        result = audit.inspect_embedded_wasm(b'"' + base64.b64encode(wasm) + b'"')
        self.assertEqual(result["sha256"], hashlib.sha256(wasm).hexdigest())
        self.assertEqual(result["observed_strings"], ["WebP decode failed"])
        for body in (b"no embedded module", b'"AGFzbQ=="', b'"AGFzbQ==" "AGFzbQ=="'):
            with self.subTest(body=body), self.assertRaises(ValueError):
                audit.inspect_embedded_wasm(body)
