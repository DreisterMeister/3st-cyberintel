
import json
import logging

from pathlib import Path
from datetime import datetime, timezone


BASE_DIR = Path(__file__).resolve().parent.parent
CACHE_DIR = BASE_DIR / ".collector-cache"

MAX_CACHE_AGE_SECONDS = 48 * 60 * 60

ALLOWED_SOURCES = {
    "news",
    "nvd"
}


def utc_now():

    return datetime.now(timezone.utc)


def cache_path(source):

    if source not in ALLOWED_SOURCES:

        raise ValueError("Invalid cache source")

    return CACHE_DIR / f"{source}.json"


def save_cache(source, data):

    if not isinstance(data, list):

        raise ValueError("Invalid cache dataset")

    path = cache_path(source)

    CACHE_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    temporary_path = path.with_suffix(".tmp")

    payload = {

        "schema_version": 1,

        "source": source,

        "cached_at": utc_now().isoformat(),

        "data": data
    }

    with temporary_path.open(
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            payload,
            file,
            indent=4,
            ensure_ascii=False,
            allow_nan=False
        )

    temporary_path.replace(path)

    logging.info(
        "Cache saved: %s",
        source
    )


def load_cache(source):

    path = cache_path(source)

    if not path.is_file():

        logging.info(
            "No cached data available: %s",
            source
        )

        return None

    try:

        with path.open(
            encoding="utf-8"
        ) as file:

            payload = json.load(file)

        if not isinstance(payload, dict):

            raise ValueError("Invalid cache structure")

        if payload.get("schema_version") != 1:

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
        OverflowError
    ):

        logging.warning(
            "Invalid cache ignored: %s",
            source
        )

        return None
