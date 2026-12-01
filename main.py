
import json
import logging

from pathlib import Path
from datetime import datetime, timezone

from collectors.news import collect_news


BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)


def save_json(filename, data):

    DATA_DIR.mkdir(parents=True, exist_ok=True)

    path = DATA_DIR / filename
    temporary_path = path.with_suffix(".tmp")

    with temporary_path.open("w", encoding="utf-8") as file:

        json.dump(
            data,
            file,
            indent=4,
            ensure_ascii=False
        )

    temporary_path.replace(path)

    logging.info("Saved %s", path)


def main():

    logging.info("Starting 3ST CyberIntel")

    news = collect_news()

    save_json("news.json", news)

    metadata = {
        "last_update": datetime.now(timezone.utc).isoformat(),
        "test_mode": False,
        "version": "0.1.0",
        "news_count": len(news)
    }

    save_json("metadata.json", metadata)

    logging.info("CyberIntel update completed")


if __name__ == "__main__":
    main()
