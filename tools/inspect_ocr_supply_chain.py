"""Acquire approved OCR archives into quarantine; never install or execute them.

No application assets are written. Adoption requires separate native/licence gates.
"""
import argparse
import base64
import gzip
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import tarfile
import time

import requests

MAX_EXPANDED = 64 * 1024 * 1024
MAX_ENTRIES = 128
PACKAGES = {
    "runtime": {
        "version": "7.0.0", "name": "tesseract.js",
        "url": "https://registry.npmjs.org/tesseract.js/-/tesseract.js-7.0.0.tgz",
        "integrity": "sha512-exPBkd+z+wM1BuMkx/Bjv43OeLBxhL5kKWsz/9JY+DXcXdiBjiAch0V49QR3oAJqCaL5qURE0vx9Eo+G5YE7mA==",
        "source_commit": "42eae669e4b3a66429d8516f078912cc747a89df",
        "files": {
            "dist/tesseract.min.js": (62961, "AAwn2c0N72Vfd7NscqOJwKsTeTqjHLTXqrVtCcCvvH4="),
            "dist/worker.min.js": (111307, "V2t99+M5PhN+UYSTV8mttT/nrBu2m/oGzz1hUg8YLG0="),
        },
        "notices": ["LICENSE.md", "dist/tesseract.min.js.LICENSE.txt", "dist/worker.min.js.LICENSE.txt"],
    },
    "core": {
        "version": "7.0.0", "name": "tesseract.js-core",
        "url": "https://registry.npmjs.org/tesseract.js-core/-/tesseract.js-core-7.0.0.tgz",
        "integrity": "sha512-WnNH518NzmbSq9zgTPeoF8c+xmilS8rFIl1YKbk/ptuuc7p6cLNELNuPAzcmsYw450ca6bLa8j3t0VAtq435Vw==",
        "source_commit": "acffef2b66eb44a31df297e11d905f4b39001068",
        "files": {
            "tesseract-core.wasm.js": (4687944, "C8bOPl+70M2JcGzy/XCWDjNy9PAe4kJlsmmQgIqusoY="),
            "tesseract-core-lstm.wasm.js": (3896484, "7vX4svjiDhUGgLIK2uxKYLq6/uOtvoqUWDyB/uRuhoA="),
            "tesseract-core-simd.wasm.js": (4690932, "a2HvTpEbXPV+ZWu/6YPW4rNxGgLdFkFU3doGRWbo4J0="),
            "tesseract-core-simd-lstm.wasm.js": (3899472, "xYtGpMeWwLivzPd1kdW4dbaJa0XUArvOjKpvU2JEezg="),
            "tesseract-core-relaxedsimd.wasm.js": (4697227, "hDB0qlutHMZCG3SoYgF2jO2fJEeV5NgUNUNaYaQM5TU="),
            "tesseract-core-relaxedsimd-lstm.wasm.js": (3905767, "hhpTbPnvjmPLZE1XurOcOI8399a29gAkt0HF9rOaWbM="),
        },
        "notices": ["LICENSE"],
    },
    "english": {
        "version": "1.0.0", "name": "@tesseract.js-data/eng",
        "url": "https://registry.npmjs.org/@tesseract.js-data/eng/-/eng-1.0.0.tgz",
        "integrity": "sha512-mbTumm6KQPUHyzTPQaF3ObXYnx0SqqfV2nabqFVQBwD6Kl7PhGSLSzOlfFTWy0P3BjghaSKA2W9GB19Jk+ZcTg==",
        "source_commit": None,
        "files": {"4.0.0_best_int/eng.traineddata.gz": (2952873, "RbTLNGckrBd08cNvQvGCuIe82yjr5j5v/5CsQfP8/5E=")},
        "notices": [],
    },
}


def bounded_read(stream, maximum):
    chunks, size = [], 0
    while True:
        chunk = stream.read(min(65536, maximum - size + 1))
        if not chunk:
            return b"".join(chunks)
        size += len(chunk)
        if size > maximum:
            raise ValueError("Resource limit exceeded")
        chunks.append(chunk)


def verify_integrity(data, integrity):
    if not integrity.startswith("sha512-"):
        raise ValueError("Unsupported integrity algorithm")
    expected = base64.b64decode(integrity[7:], validate=True)
    if len(expected) != 64 or hashlib.sha512(data).digest() != expected:
        raise ValueError("Archive integrity mismatch")


def inspect_embedded_wasm(body):
    """Decode for static inspection only; never instantiate untrusted WebAssembly."""
    matches = re.findall(rb'["\x27](AGFzbQ[A-Za-z0-9+/=]+)["\x27]', body)
    if len(matches) != 1:
        raise ValueError("Expected one embedded WASM payload")
    wasm = base64.b64decode(matches[0], validate=True)
    if not wasm.startswith(b"\x00asm\x01\x00\x00\x00"):
        raise ValueError("Unexpected WASM header")
    markers = [b"invalid WebP file", b"WebP decode failed", b"pixReadStreamWebP"]
    return {"bytes": len(wasm), "sha256": hashlib.sha256(wasm).hexdigest(),
            "observed_strings": [value.decode("ascii") for value in markers if value in wasm],
            "interpretation": "Static strings are not proof of patch state or exploit reachability"}


def inspect_archive(data, package, remaining):
    verify_integrity(data, package["integrity"])
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
        expanded = bounded_read(stream, remaining)
    selected, entries, names = {}, [], set()
    allowed = set(package["files"]) | set(package["notices"]) | {"package.json"}
    with tarfile.open(fileobj=io.BytesIO(expanded), mode="r:") as archive:
        for member in archive:
            if len(entries) >= MAX_ENTRIES:
                raise ValueError("Archive entry limit exceeded")
            path = PurePosixPath(member.name)
            if (not re.fullmatch(r"[A-Za-z0-9._/-]+", member.name)
                    or path.is_absolute() or ".." in path.parts
                    or not path.parts or path.parts[0] != "package"
                    or not (member.isfile() or member.isdir())
                    or member.size < 0 or member.size > 16 * 1024 * 1024):
                raise ValueError("Unsafe archive entry")
            name = "/".join(path.parts[1:])
            if name.casefold() in names:
                raise ValueError("Duplicate archive path")
            names.add(name.casefold())
            entries.append(name)
            if name in allowed:
                if not member.isfile():
                    raise ValueError("Expected regular file")
                with archive.extractfile(member) as stream:
                    body = bounded_read(stream, member.size)
                if len(body) != member.size:
                    raise ValueError("Incomplete archive member")
                selected[name] = body
    if not allowed.issubset(selected):
        raise ValueError("Missing allowlisted archive member")
    metadata = json.loads(selected["package.json"])
    if metadata.get("name") != package["name"] or metadata.get("version") != package["version"]:
        raise ValueError("Package identity mismatch")
    for name, (size, checksum) in package["files"].items():
        body = selected[name]
        if len(body) != size or base64.b64encode(hashlib.sha256(body).digest()).decode() != checksum:
            raise ValueError("Asset catalog mismatch")
    return selected, len(expanded), len(entries)


def download(url, maximum=MAX_EXPANDED):
    deadline = time.monotonic() + 120
    with requests.get(url, headers={"Accept-Encoding": "identity"}, stream=True,
                      timeout=(5, 30), allow_redirects=False) as response:
        if response.status_code != 200 or response.headers.get("Content-Encoding", "identity") != "identity":
            raise ValueError("Unexpected archive transport response")
        length = response.headers.get("Content-Length")
        if length is not None and (not length.isdecimal() or int(length) > maximum):
            raise ValueError("Archive download limit exceeded")
        chunks, size = [], 0
        for chunk in response.iter_content(65536):
            size += len(chunk)
            if size > maximum or time.monotonic() > deadline:
                raise ValueError("Archive download budget exceeded")
            chunks.append(chunk)
        return b"".join(chunks)


def inspect(quarantine):
    quarantine = Path(quarantine).resolve()
    workspace = Path(__file__).resolve().parents[1]
    if quarantine.is_relative_to(workspace):
        raise ValueError("Quarantine must be outside the repository/publication tree")
    if quarantine.exists():
        raise ValueError("Use a fresh quarantine directory")
    quarantine.mkdir(parents=True)
    manifest = {"schema_version": 1, "status": "inspection-only-not-approved-for-adoption", "packages": [], "files": []}
    remaining, total_entries = MAX_EXPANDED, 0
    for key, package in PACKAGES.items():
        data = download(package["url"])
        selected, expanded, entries = inspect_archive(data, package, remaining)
        remaining -= expanded
        total_entries += entries
        if total_entries > MAX_ENTRIES:
            raise ValueError("Combined archive entry limit exceeded")
        manifest["packages"].append({"name": package["name"], "version": package["version"],
            "url": package["url"], "integrity": package["integrity"], "source_commit": package["source_commit"],
            "archive_bytes": len(data), "expanded_tar_bytes": expanded, "entries": entries})
        for name, body in selected.items():
            target = quarantine / key / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(body)
            record = {"path": f"{key}/{name}", "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest(),
                      "kind": "payload" if name in package["files"] else "package-metadata-or-notice"}
            manifest["files"].append(record)
        model = selected.get("4.0.0_best_int/eng.traineddata.gz")
        if model:
            with gzip.GzipFile(fileobj=io.BytesIO(model)) as stream:
                raw = bounded_read(stream, 32 * 1024 * 1024)
            manifest["model"] = {"expanded_bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    manifest["payload_bytes"] = sum(f["bytes"] for f in manifest["files"] if f["kind"] == "payload")
    manifest["selected_bytes"] = sum(f["bytes"] for f in manifest["files"])
    manifest["static_wasm"] = [dict(path=record["path"], **inspect_embedded_wasm(
        (quarantine / record["path"]).read_bytes())) for record in manifest["files"]
        if record["path"].endswith(".wasm.js")]
    if manifest["selected_bytes"] > 32 * 1024 * 1024:
        raise ValueError("Vendor ceiling exceeded")
    (quarantine / "inspection-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--quarantine-dir", required=True)
    result = inspect(parser.parse_args().quarantine_dir)
    print(json.dumps({"status": result["status"], "packages": len(result["packages"]),
        "files": len(result["files"]), "payload_bytes": result["payload_bytes"],
        "selected_bytes": result["selected_bytes"], "model_expanded_bytes": result["model"]["expanded_bytes"]}))
