
import csv
import gzip
import io
import logging
import math
import re
import zlib

from datetime import date, datetime
from urllib.parse import urljoin, urlparse

from intelligence.api_retry import get_with_retry
from intelligence.runtime_budget import check_budget


EPSS_URL = (
    "https://epss.empiricalsecurity.com/"
    "epss_scores-current.csv.gz"
)

HTTP_TIMEOUT = (5, 30)
MAX_REDIRECTS = 1
MAX_COMPRESSED_BYTES = 32 * 1024 * 1024
MAX_DECOMPRESSED_BYTES = 64 * 1024 * 1024
MAX_LINE_BYTES = 4096
MAX_RECORDS = 2_000_000
CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


def redirect_url(current_url, location):
    """Only follow the publisher's same-origin HTTPS file redirects."""
    if not isinstance(location, str) or not location:
        raise ValueError("Missing EPSS redirect location")
    target = urljoin(current_url, location)
    parsed = urlparse(target)
    if (
        parsed.scheme != "https"
        or parsed.hostname != "epss.empiricalsecurity.com"
        or parsed.port not in (None, 443)
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or parsed.query
        or not re.fullmatch(
            r"/epss_scores-(?:current|[0-9]{4}-[0-9]{2}-[0-9]{2})\.csv\.gz",
            parsed.path
        )
    ):
        raise ValueError("Unsafe EPSS redirect")
    return target


def download_dataset():
    url = EPSS_URL
    visited = set()
    for hop in range(MAX_REDIRECTS + 1):
        if url in visited:
            raise ValueError("EPSS redirect loop")
        visited.add(url)
        response = get_with_retry(
            url, timeout=HTTP_TIMEOUT, allow_redirects=False, stream=True,
            headers={
                "User-Agent": "3ST-CyberIntel/0.1.0",
                "Accept-Encoding": "identity"
            }
        )
        try:
            response.raise_for_status()
            if response.status_code in (301, 302, 303, 307, 308):
                if hop == MAX_REDIRECTS:
                    raise ValueError("EPSS redirect limit exceeded")
                url = redirect_url(url, response.headers.get("Location"))
                continue
            if response.status_code != 200:
                raise ValueError("Unexpected EPSS HTTP status")
            if response.headers.get("Content-Encoding", "identity").lower() != "identity":
                raise ValueError("Unexpected EPSS HTTP content encoding")
            length = response.headers.get("Content-Length")
            if length is not None:
                if not re.fullmatch(r"[0-9]+", length):
                    raise ValueError("Invalid EPSS content length")
                length = int(length)
                if length <= 0 or length > MAX_COMPRESSED_BYTES:
                    raise ValueError("EPSS compressed download limit exceeded")
            content = bytearray()
            for chunk in response.iter_content(chunk_size=64 * 1024):
                check_budget()
                if len(content) + len(chunk) > MAX_COMPRESSED_BYTES:
                    raise ValueError("EPSS compressed download limit exceeded")
                content.extend(chunk)
            if not content or (length is not None and len(content) != length):
                raise ValueError("Incomplete EPSS download")
            return content
        finally:
            response.close()
    raise ValueError("EPSS redirect limit exceeded")


def validate_metadata(line):
    fields = {}
    for part in line.lstrip("#").strip().split(","):
        key, separator, value = part.partition(":")
        if not separator or key in fields or not value:
            raise ValueError("Invalid EPSS metadata")
        fields[key] = value
    if not re.fullmatch(r"v[0-9]{4}\.[0-9]{2}\.[0-9]{2}", fields.get("model_version", "")):
        raise ValueError("Invalid EPSS model version")
    date.fromisoformat(fields["model_version"][1:].replace(".", "-"))
    score_date = fields.get("score_date", "")
    if re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", score_date):
        date.fromisoformat(score_date)
    elif "T" in score_date:
        if datetime.fromisoformat(score_date).tzinfo is None:
            raise ValueError("Missing EPSS score timezone")
    else:
        raise ValueError("Invalid EPSS score date")
    return fields


def probability(value):
    # float accepts whitespace and underscores; source cells must be decimals.
    if not re.fullmatch(r"(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?", value):
        raise ValueError("Invalid EPSS numeric value")
    result = float(value)
    if not math.isfinite(result) or not 0 <= result <= 1:
        raise ValueError("EPSS metric outside probability range")
    return result


def parse_dataset(content, requested_ids, metadata=None):
    """Validate every row and gzip trailer, even after all requested IDs match.

    The source has no declared record count: structural validity cannot prove
    that a publisher supplied every scored CVE. Missing scores stay unknown.
    """
    scores = {}
    seen = set()
    header = None
    metadata_seen = False
    total_bytes = 0
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(content)) as compressed:
            while True:
                check_budget()
                raw = compressed.readline(MAX_LINE_BYTES + 1)
                if not raw:
                    break  # Reading to EOF verifies gzip CRC and length.
                total_bytes += len(raw)
                if len(raw) > MAX_LINE_BYTES or total_bytes > MAX_DECOMPRESSED_BYTES:
                    raise ValueError("EPSS decompression limit exceeded")
                if not raw.endswith(b"\n"):
                    raise ValueError("Incomplete EPSS line")
                line = raw.decode("utf-8-sig" if total_bytes == len(raw) else "utf-8")
                if line.startswith("#"):
                    if header is not None or metadata_seen:
                        raise ValueError("Unexpected EPSS metadata line")
                    fields = validate_metadata(line)
                    if metadata is not None:
                        metadata.update(fields)
                    metadata_seen = True
                    continue
                cells = next(csv.reader([line], strict=True))
                if header is None:
                    if len(cells) != 3 or set(cells) != {"cve", "epss", "percentile"}:
                        raise ValueError("Invalid EPSS CSV header")
                    header = cells
                    continue
                if len(cells) != len(header):
                    raise ValueError("Invalid EPSS CSV row")
                row = dict(zip(header, cells))
                cve_id = row["cve"]
                if not CVE_PATTERN.fullmatch(cve_id):
                    raise ValueError("Invalid EPSS CVE identifier")
                if cve_id in seen:
                    raise ValueError("Duplicate EPSS CVE identifier")
                seen.add(cve_id)
                if len(seen) > MAX_RECORDS:
                    raise ValueError("EPSS record limit exceeded")
                entry = {
                    "epss": probability(row["epss"]),
                    "percentile": probability(row["percentile"])
                }
                if cve_id in requested_ids:
                    scores[cve_id] = entry
    except zlib.error as error:
        raise ValueError("Invalid EPSS gzip data") from error
    if header is None or not seen:
        raise ValueError("Empty EPSS dataset")
    return scores


def collect_epss(cve_ids):

    logging.info("Fetching FIRST EPSS dataset")

    if isinstance(cve_ids, (str, bytes)):
        raise ValueError("Expected EPSS CVE identifiers")
    requested_ids = set(cve_ids)
    if any(not isinstance(cve_id, str) or not CVE_PATTERN.fullmatch(cve_id)
           for cve_id in requested_ids):
        raise ValueError("Invalid requested EPSS CVE identifier")
    scores = parse_dataset(download_dataset(), requested_ids)

    logging.info(
        "Collected EPSS scores for %s CVEs",
        len(scores)
    )

    return scores


def enrich_with_epss(cves, scores):

    for cve in cves:

        entry = scores.get(cve["id"])

        cve["epss"] = (
            entry["epss"] if entry else None
        )

        cve["epss_percentile"] = (
            entry["percentile"] if entry else None
        )

    return cves
