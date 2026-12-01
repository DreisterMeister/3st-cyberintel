
import logging
import random
import time
import math

from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

import requests


MAX_ATTEMPTS = 3

BASE_DELAY = 2.0

MAX_DELAY = 30.0

RETRYABLE_STATUS_CODES = {
    429,
    500,
    502,
    503,
    504
}


def parse_retry_after(value):

    if not value:
        return None

    try:

        seconds = float(value)

        if math.isfinite(seconds) and seconds >= 0:
            return seconds

        return None

    except (ValueError, TypeError):
        pass

    try:

        retry_date = parsedate_to_datetime(value)

        if retry_date.tzinfo is None:

            retry_date = retry_date.replace(
                tzinfo=timezone.utc
            )

        seconds = (
            retry_date -
            datetime.now(timezone.utc)
        ).total_seconds()

        return max(0.0, seconds)

    except (ValueError, TypeError, OverflowError):

        return None


def calculate_delay(attempt, retry_after=None):

    delay = BASE_DELAY * (2 ** (attempt - 1))

    # Jitter prevents synchronized retries.

    jitter = random.uniform(
        0,
        delay * 0.25
    )

    delay += jitter

    if retry_after is not None:

        delay = max(
            delay,
            retry_after
        )

    return min(
        delay,
        MAX_DELAY
    )


def post_with_retry(
    url,
    *,
    post=None,
    **kwargs
):

    if post is None:

        post = requests.post

    for attempt in range(
        1,
        MAX_ATTEMPTS + 1
    ):

        logging.info(
            "API attempt %d/%d",
            attempt,
            MAX_ATTEMPTS
        )

        try:

            response = post(
                url,
                **kwargs
            )

        except requests.exceptions.SSLError:

            # TLS verification failures are
            # not treated as temporary outages.

            raise

        except (
            requests.ConnectionError,
            requests.Timeout
        ) as error:

            if attempt >= MAX_ATTEMPTS:

                logging.warning(
                    "API retry limit reached"
                )

                raise

            delay = calculate_delay(
                attempt
            )

            logging.warning(
                "Temporary API failure: %s. "
                "Retrying in %.2f seconds",
                type(error).__name__,
                delay
            )

            time.sleep(delay)

            continue

        status = response.status_code

        if status not in RETRYABLE_STATUS_CODES:

            return response

        if attempt >= MAX_ATTEMPTS:

            logging.warning(
                "API retry limit reached: HTTP %d",
                status
            )

            return response

        retry_after = parse_retry_after(
            response.headers.get("Retry-After")
        )

        # Do not retry earlier than requested
        # by the remote service.

        if (
            retry_after is not None
            and retry_after > MAX_DELAY
        ):

            logging.warning(
                "Retry-After exceeds maximum wait. "
                "Returning HTTP %d",
                status
            )

            return response

        delay = calculate_delay(
            attempt,
            retry_after
        )

        logging.warning(
            "Temporary API status: HTTP %d. "
            "Retrying in %.2f seconds",
            status,
            delay
        )

        response.close()

        time.sleep(delay)

    raise RuntimeError(
        "Unexpected retry loop termination"
    )
