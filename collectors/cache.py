
import json
import logging
import math
import os
import tempfile

from pathlib import Path
from datetime import datetime, timezone
from intelligence.runtime_budget import check_budget


BASE_DIR = Path(__file__).resolve().parent.parent
CACHE_DIR = BASE_DIR / ".collector-cache"

MAX_CACHE_AGE_SECONDS = 48 * 60 * 60
MAX_CACHE_BYTES = 64 * 1024 * 1024


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate cache JSON field")
        result[key] = value
    return result


def reject_constant(value):
    raise ValueError("Non-finite cache JSON value")


def finite_float(value):
    result = float(value)
    if not math.isfinite(result):
        raise ValueError("Non-finite cache JSON value")
    return result


ALLOWED_SOURCES = {
    "news",
    "nvd",
    "github-advisories"
}


def utc_now():

    return datetime.now(timezone.utc)


def cache_path(source):

    if source not in ALLOWED_SOURCES:

        raise ValueError("Invalid cache source")

    return CACHE_DIR / f"{source}.json"


def cache_limit(max_bytes):
    if max_bytes is None:
        return MAX_CACHE_BYTES
    if type(max_bytes) is not int or max_bytes <= 0:
        raise ValueError("Invalid cache byte limit")
    return min(max_bytes, MAX_CACHE_BYTES)


def save_cache(source, data, *, max_bytes=None):
    limit = cache_limit(max_bytes)

    if not isinstance(data, list):

        raise ValueError("Invalid cache dataset")

    path = cache_path(source)

    CACHE_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    payload = {

        "schema_version": 1,

        "source": source,

        "cached_at": utc_now().isoformat(),

        "data": data
    }

    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(dir=CACHE_DIR, delete=False) as file:
            temporary_path = Path(file.name)
            size = 0
            encoder = json.JSONEncoder(indent=4, ensure_ascii=False, allow_nan=False)
            for chunk in encoder.iterencode(payload):
                check_budget()
                encoded = chunk.encode("utf-8")
                size += len(encoded)
                if size > limit:
                    raise ValueError("Cache byte limit exceeded")
                file.write(encoded)
            file.flush()
            os.fsync(file.fileno())
        check_budget()
        temporary_path.replace(path)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)

    logging.info(
        "Cache saved: %s",
        source
    )


def load_cache(source, *, max_bytes=None):
    limit = cache_limit(max_bytes)

    path = cache_path(source)

    if not path.is_file():

        logging.info(
            "No cached data available: %s",
            source
        )

        return None

    try:

        with path.open("rb") as file:
            content = file.read(limit + 1)
        if len(content) > limit:
            raise ValueError("Cache byte limit exceeded")
        payload = json.loads(content, object_pairs_hook=unique_fields,
                             parse_constant=reject_constant, parse_float=finite_float)

        if not isinstance(payload, dict):

            raise ValueError("Invalid cache structure")

        if type(payload.get("schema_version")) is not int or payload["schema_version"] != 1:

            raise ValueError("Invalid cache version")

        if payload.get("source") != source:

            raise ValueError("Cache source mismatch")

        data = payload.get("data")

        if not isinstance(data, list):

            raise ValueError("Invalid cached dataset")

        cached_at = datetime.fromisoformat(
            payload["cached_at"]
        )

        if cached_at.tzinfo is None:

            raise ValueError("Missing cache timezone")

        age = (
            utc_now() - cached_at
        ).total_seconds()

        if age < 0:

            raise ValueError("Future cache timestamp")

        if age > MAX_CACHE_AGE_SECONDS:

            logging.warning(
                "Cache expired: %s",
                source
            )

            return None

        logging.info(
            "Cache available: %s, age %.1f hours",
            source,
            age / 3600
        )

        return {

            "data": data,

            "cached_at": cached_at.isoformat(),

            "age_seconds": int(age)
        }

    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        OverflowError,
        RecursionError
    ):

        logging.warning(
            "Invalid cache ignored: %s",
            source
        )

        return None
