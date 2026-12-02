"""Reviewed endpoints and provenance. Feed contents cannot configure sources."""
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

SOURCES = {
    "the-hacker-news": {"name": "The Hacker News", "language": "en",
        "url": "https://feeds.feedburner.com/TheHackersNews",
        "article_hosts": ("thehackernews.com",)},
    "bleeping-computer": {"name": "BleepingComputer", "language": "en",
        "url": "https://www.bleepingcomputer.com/feed/",
        "article_hosts": ("www.bleepingcomputer.com",)},
    "security-week": {"name": "SecurityWeek", "language": "en",
        "url": "https://www.securityweek.com/feed/",
        "article_hosts": ("www.securityweek.com",)},
    "heise-security": {"name": "heise security", "language": "de",
        "url": "https://www.heise.de/security/feed.xml",
        "article_hosts": ("www.heise.de",)},
}
# Explicit owner-approved AI scope; never derive this from the source registry.
AI_NEWS_SOURCE_IDS = frozenset({"the-hacker-news", "bleeping-computer", "security-week"})
MAX_SOURCES = 8
MAX_ARTICLES_PER_SOURCE = 20
# Accommodate every source's complete bounded selection: new sources cannot evict
# existing AI-eligible articles before the briefing applies its own allowlist.
MAX_TOTAL_ARTICLES = MAX_SOURCES * MAX_ARTICLES_PER_SOURCE
MAX_TITLE = 300
MAX_URL = 2048


def normalize_url(value):
    if not isinstance(value, str) or not value or len(value) > MAX_URL or any(
            ord(c) <= 32 or ord(c) == 127 for c in value) or "\\" in value:
        raise ValueError("Invalid article URL")
    try:
        p = urlsplit(value)
        if (p.scheme not in ("http", "https") or not p.hostname or
                p.username is not None or p.password is not None):
            raise ValueError("Invalid article URL")
        port = p.port
        host = p.hostname.lower()
        authority = f"[{host}]" if ":" in host else host
        if port is not None and (p.scheme, port) not in (("http", 80), ("https", 443)):
            authority += f":{port}"
        return urlunsplit((p.scheme.lower(), authority, p.path or "/", p.query, ""))
    except (ValueError, UnicodeError) as error:
        raise ValueError("Invalid article URL") from error


def timestamp(value):
    if not isinstance(value, str):
        raise ValueError("Invalid news timestamp")
    try:
        date = datetime.fromisoformat(value)
        if date.tzinfo is None:
            raise ValueError("Missing news timezone")
        return date.astimezone(timezone.utc)
    except (ValueError, OverflowError) as error:
        raise ValueError("Invalid news timestamp") from error


def validate_sources():
    if not 1 <= len(SOURCES) <= MAX_SOURCES:
        raise ValueError("Invalid source count")
    urls = set()
    for source_id, config in SOURCES.items():
        if (not isinstance(source_id, str) or not source_id or
                any(c not in "abcdefghijklmnopqrstuvwxyz0123456789-" for c in source_id) or
                not isinstance(config.get("name"), str) or not config["name"] or
                config.get("language") not in ("en", "de") or
                not config.get("article_hosts")):
            raise ValueError("Invalid source configuration")
        url = normalize_url(config["url"])
        if not url.startswith("https://") or url in urls:
            raise ValueError("Invalid source endpoint")
        urls.add(url)


def valid_provenance(article):
    if not isinstance(article, dict):
        return False
    config = SOURCES.get(article.get("source_id")) if isinstance(article.get("source_id"), str) else None
    if not config or article.get("source") != config["name"] or article.get("language") != config["language"]:
        return False
    try:
        p = urlsplit(normalize_url(article.get("url")))
        return p.scheme == "https" and p.port in (None, 443) and p.hostname in config["article_hosts"]
    except ValueError:
        return False


def article_order(article):
    try:
        seconds = timestamp(article.get("published")).timestamp()
    except ValueError:
        seconds = float("-inf")
    return (-seconds, article.get("source_id", ""), article.get("url", ""), article.get("title", ""))


def ai_news(news):
    return [a for a in news if isinstance(a.get("source_id"), str) and
            a["source_id"] in AI_NEWS_SOURCE_IDS and valid_provenance(a)]
