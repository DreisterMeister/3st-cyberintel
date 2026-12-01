
import re
import unicodedata

from html.parser import HTMLParser


MAX_TITLE_LENGTH = 300
MAX_SOURCE_LENGTH = 100
MAX_DESCRIPTION_LENGTH = 800

MAX_RAW_LENGTH = 20000


class TextExtractor(HTMLParser):

    BLOCKED_TAGS = {
        "script",
        "style",
        "iframe",
        "object",
        "template",
        "noscript"
    }

    def __init__(self):

        super().__init__(
            convert_charrefs=True
        )

        self.parts = []
        self.blocked = []

    def handle_starttag(self, tag, attrs):

        if tag in self.BLOCKED_TAGS:

            self.blocked.append(tag)

        elif not self.blocked:

            self.parts.append(" ")

    def handle_endtag(self, tag):

        if self.blocked:

            if tag == self.blocked[-1]:

                self.blocked.pop()

        else:

            self.parts.append(" ")

    def handle_data(self, data):

        if not self.blocked:

            self.parts.append(data)

    def get_text(self):

        return "".join(self.parts)


def sanitize_text(value, max_length):

    if not isinstance(value, str):

        return ""

    if (
        type(max_length) is not int
        or max_length <= 0
    ):

        raise ValueError(
            "Invalid maximum text length"
        )

    # Limit processing of oversized input.

    value = value[:MAX_RAW_LENGTH]

    # Normalize Unicode characters.

    value = unicodedata.normalize(
        "NFKC",
        value
    )

    # Remove HTML markup and blocked content.

    parser = TextExtractor()

    parser.feed(value)
    parser.close()

    value = parser.get_text()

    # Remove invisible and control characters.

    cleaned = []

    for char in value:

        if char.isspace():

            cleaned.append(" ")

        elif not unicodedata.category(
            char
        ).startswith("C"):

            cleaned.append(char)

    value = "".join(cleaned)

    # Normalize repeated whitespace.

    value = re.sub(
        r"\s+",
        " ",
        value
    ).strip()

    # Enforce the final output length.

    return value[:max_length].strip()


def sanitize_news_for_ai(article):

    if not isinstance(article, dict):

        return {
            "title": "",
            "source": ""
        }

    return {

        "title": sanitize_text(
            article.get("title"),
            MAX_TITLE_LENGTH
        ),

        "source": sanitize_text(
            article.get("source"),
            MAX_SOURCE_LENGTH
        )
    }


def sanitize_cve_description(description):

    return sanitize_text(
        description,
        MAX_DESCRIPTION_LENGTH
    )
