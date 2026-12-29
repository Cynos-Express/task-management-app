"""Stdlib-only HTML sanitizer & plain-text converter for task rich notes."""

from html import escape, unescape
from html.parser import HTMLParser
import re

ALLOWED_TAGS = {"b", "strong", "i", "em", "u", "s", "strike", "ul", "ol", "li", "p", "br", "div", "h3", "blockquote"}
VOID_TAGS = {"br"}
DROP_CONTENT_TAGS = {"script", "style", "iframe", "object", "embed"}


class _SafeNoteSanitizer(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.out: list[str] = []
        self._drop_depth = 0
        self._tag_stack: list[str] = []

    def handle_starttag(self, tag: str, attrs) -> None:
        t = tag.lower()
        if t in DROP_CONTENT_TAGS:
            self._drop_depth += 1
            return
        if self._drop_depth > 0:
            return
        if t in ALLOWED_TAGS:
            if t in VOID_TAGS:
                self.out.append("<br>")
            else:
                self.out.append(f"<{t}>")
                self._tag_stack.append(t)

    def handle_startendtag(self, tag: str, attrs) -> None:
        t = tag.lower()
        if self._drop_depth == 0 and t in VOID_TAGS:
            self.out.append("<br>")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in DROP_CONTENT_TAGS:
            if self._drop_depth > 0:
                self._drop_depth -= 1
            return
        if self._drop_depth > 0:
            return
        if t in ALLOWED_TAGS and t not in VOID_TAGS and t in self._tag_stack:
            # Close back to matching tag safely
            while self._tag_stack:
                top = self._tag_stack.pop()
                self.out.append(f"</{top}>")
                if top == t:
                    break

    def handle_data(self, data: str) -> None:
        if self._drop_depth == 0:
            self.out.append(escape(data, quote=False))

    def handle_entityref(self, name: str) -> None:
        if self._drop_depth == 0:
            self.out.append(f"&{name};")

    def handle_charref(self, name: str) -> None:
        if self._drop_depth == 0:
            self.out.append(f"&#{name};")

    def get_html(self) -> str:
        while self._tag_stack:
            self.out.append(f"</{self._tag_stack.pop()}>")
        return "".join(self.out).strip()


def sanitize_rich_html(raw: str | None) -> str:
    """Keep only safe basic formatting tags (bold, italic, underline, lists, headings)."""
    if not raw:
        return ""
    text = raw.strip()
    if not text:
        return ""
    parser = _SafeNoteSanitizer()
    parser.feed(text)
    parser.close()
    cleaned = parser.get_html()
    # Treat empty editor boilerplate like <p><br></p> as empty string
    if not html_to_plain_text(cleaned):
        return ""
    return cleaned


def html_to_plain_text(raw: str | None) -> str:
    """Convert sanitized rich note HTML to readable plain text for summaries & validation."""
    if not raw:
        return ""
    s = raw
    s = re.sub(r"<\s*br\s*/?\s*>", "\n", s, flags=re.IGNORECASE)
    s = re.sub(r"<\s*li[^>]*>", "\n- ", s, flags=re.IGNORECASE)
    s = re.sub(r"</\s*(?:p|div|h3|blockquote|ul|ol)\s*>", "\n", s, flags=re.IGNORECASE)
    s = re.sub(r"<[^>]+>", "", s)
    s = unescape(s).replace("\xa0", " ")
    lines = [line.strip() for line in s.splitlines()]
    return "\n".join(line for line in lines if line).strip()
