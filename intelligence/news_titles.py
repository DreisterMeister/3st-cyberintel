"""One-pass character-reference normalization; output remains untrusted text."""
import re
from html import unescape
from html.entities import name2codepoint

TITLE_NORMALIZATION = "character-refs-v1"
REFERENCE = re.compile(r"&(?:#[xX][0-9a-fA-F]+|#[0-9]+|[A-Za-z][A-Za-z0-9]+);")
NAMED = {**name2codepoint, "apos": 39}


def decode_reference(match):
    token = match.group(0)
    if token.startswith("&#"):
        number = token[2:-1]
        point = int(number[1:], 16) if number[:1] in ("x", "X") else int(number)
        # Preserve unsupported controls/noncharacters and invalid Unicode literally.
        if (point not in (9, 10, 13) and point < 32 or 127 <= point <= 159 or
                0xD800 <= point <= 0xDFFF or 0xFDD0 <= point <= 0xFDEF or
                point > 0x10FFFF or point & 0xFFFF in (0xFFFE, 0xFFFF)):
            return token
    elif token[1:-1] not in NAMED:
        return token
    return unescape(token)


def normalize_article_title(article):
    if "title_normalization" in article:
        if article["title_normalization"] != TITLE_NORMALIZATION:
            raise ValueError("Unknown headline normalization")
        return article
    title = REFERENCE.sub(decode_reference, article["title"])
    if title == article["title"]:
        return article
    return {**article, "title": title, "title_normalization": TITLE_NORMALIZATION}
