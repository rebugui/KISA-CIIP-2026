"""Recognize a test file in an Apache, Nginx, or Tomcat directory index response."""

from html.parser import HTMLParser
import re
import sys
from urllib.parse import unquote, urlsplit

from web_error_pages import capture_response


class IndexPage(HTMLParser):
    def __init__(self):
        super().__init__()
        self.in_title = False
        self.titles = []
        self.links = []
        self.has_base = False

    def handle_starttag(self, tag, attrs):
        if tag == "title":
            self.in_title = True
            self.titles.append("")
        elif tag == "a":
            links = [value for name, value in attrs if name == "href"]
            if len(links) == 1 and links[0]:
                self.links.append(links[0])
        elif tag == "base":
            self.has_base |= any(name == "href" for name, _ in attrs)

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.in_title:
            self.titles[-1] += data

    def lists(self, filename, title_prefix):
        if self.has_base or len(self.titles) != 1:
            return False
        title = self.titles[0].strip()
        if not title.startswith(title_prefix):
            return False
        tomcat = title_prefix.endswith("[/")
        if tomcat and not title.endswith("]"):
            return False
        relative_directory = title[len(title_prefix):-1] if tomcat else title[len(title_prefix):]
        directory = "/" + relative_directory.strip("/")
        expected_link = directory.rstrip("/") + "/" + filename
        for link in self.links:
            if any(char.isspace() or ord(char) < 32 for char in link):
                continue
            try:
                target = urlsplit(link)
            except ValueError:
                continue
            if (target.scheme or target.netloc or target.query or target.fragment or link.startswith("//")
                    or re.search(r"%2f|%5c", target.path, re.IGNORECASE)):
                continue
            path = unquote(target.path)
            if "\\" in path or "//" in path or any(part in {".", ".."} for part in path.split("/")):
                continue
            if path == filename or path == expected_link:
                return True
            # Tomcat prefixes absolute links with the application context.
            if tomcat and path.startswith("/") and path.endswith(expected_link):
                return True
        return False


def inspect(filename, responses, title_prefix="Index of /"):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", filename):
        return "MANUAL"
    for path in responses:
        try:
            body, _, _ = capture_response(path, "200")
        except (OSError, ValueError):
            continue
        page = IndexPage()
        page.feed(body)
        if page.lists(filename, title_prefix):
            return "VULNERABLE"
    return "MANUAL"


if __name__ == "__main__":
    args = sys.argv[1:]
    if args[:1] == ["--tomcat"]:
        print(inspect(args[1], args[2:], title_prefix="Directory Listing For [/"))
    else:
        print(inspect(args[0], args[1:]))
