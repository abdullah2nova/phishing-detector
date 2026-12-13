"""Registrable domains from the Public Suffix List (https://publicsuffix.org).

``data/public_suffix_list.dat`` is a verbatim copy of the official list
(Mozilla Public License 2.0; its VERSION line records the snapshot). It is
read once, locally: no lookup ever touches the network. To update it,
replace the file with a fresh download from publicsuffix.org and run the
tests.

The algorithm is the list's own: the longest matching rule wins, wildcard
rules (``*.ck``) match one extra label, exception rules (``!www.ck``) win
over a wildcard, and an unlisted top-level domain is a public suffix by the
implicit ``*`` rule. Rules from both sections are used, so a site on a
shared platform (``name.github.io``) has its own registrable domain, as
browsers treat it; ``section`` says which section the deciding rule came from.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

DATA_FILE = Path(__file__).resolve().parent / "data" / "public_suffix_list.dat"


@dataclass(frozen=True)
class DomainParts:
    hostname: str                    # lower-case ASCII (punycode) hostname
    public_suffix: str               # "" for an IP address or an empty host
    registrable_domain: str | None   # None when the host is a public suffix itself, an IP or empty
    subdomain: str                   # labels before the registrable domain ("" if none)
    section: str                     # icann, private, unlisted (implicit "*" rule) or none
    is_ip: bool

    @property
    def subdomain_labels(self) -> tuple[str, ...]:
        return tuple(label for label in self.subdomain.split(".") if label)

    @property
    def registrable_label(self) -> str:
        """The registrable domain's own label: "paypal" in "www.paypal.co.uk"."""
        if not self.registrable_domain:
            return ""
        return self.registrable_domain.split(".", 1)[0]

    def to_dict(self) -> dict[str, object]:
        return {
            "hostname": self.hostname,
            "public_suffix": self.public_suffix,
            "registrable_domain": self.registrable_domain,
            "subdomain": self.subdomain,
            "suffix_section": self.section,
        }


def _to_ascii(label: str) -> str:
    if label.isascii():
        return label
    try:
        return label.encode("idna").decode("ascii")
    except UnicodeError:
        return "xn--" + label.encode("punycode").decode("ascii")


class PublicSuffixList:
    def __init__(self, text: str) -> None:
        self.rules: dict[str, str] = {}       # suffix -> section
        self.wildcards: dict[str, str] = {}   # parent of "*.parent" -> section
        self.exceptions: dict[str, str] = {}  # "!rule" without the "!" -> section
        self.version = ""
        section = "icann"
        for raw in text.splitlines():
            line = raw.strip()
            if line.startswith("//"):
                if "===BEGIN PRIVATE DOMAINS===" in line:
                    section = "private"
                elif "===BEGIN ICANN DOMAINS===" in line:
                    section = "icann"
                elif line.startswith("// VERSION:"):
                    self.version = line.split(":", 1)[1].strip()
                continue
            if not line:
                continue
            rule = line.split()[0].casefold()
            try:
                if rule.startswith("!"):
                    self.exceptions[".".join(_to_ascii(label) for label in rule[1:].split("."))] = section
                elif rule.startswith("*."):
                    self.wildcards[".".join(_to_ascii(label) for label in rule[2:].split("."))] = section
                else:
                    self.rules[".".join(_to_ascii(label) for label in rule.split("."))] = section
            except UnicodeError:
                continue
        # The most labels a matching suffix can span (a wildcard adds one).
        self.max_labels = 1 + max(
            (key.count(".") + 1 for table in (self.rules, self.wildcards, self.exceptions) for key in table),
            default=1,
        )

    def split(self, hostname: str) -> DomainParts:
        host = hostname.casefold().strip().rstrip(".")
        if not host:
            return DomainParts("", "", None, "", "none", False)
        try:
            ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            pass
        else:
            return DomainParts(host, "", None, "", "none", True)
        labels = [_to_ascii(label) if label else label for label in host.split(".")]
        host = ".".join(labels)
        if any(not label for label in labels):
            return DomainParts(host, "", None, "", "none", False)

        suffix_start: int | None = None
        section = "unlisted"
        # Only the last few labels can form a listed suffix; starting there keeps
        # a host of thousands of labels linear instead of quadratic.
        for index in range(max(0, len(labels) - self.max_labels), len(labels)):
            candidate = ".".join(labels[index:])
            if candidate in self.exceptions:
                suffix_start, section = index + 1, self.exceptions[candidate]
                break
            if candidate in self.rules:
                suffix_start, section = index, self.rules[candidate]
                break
            parent = ".".join(labels[index + 1:])
            if parent and parent in self.wildcards:
                suffix_start, section = index, self.wildcards[parent]
                break
        if suffix_start is None:
            suffix_start = len(labels) - 1  # the implicit "*" rule
        public_suffix = ".".join(labels[suffix_start:])
        if suffix_start == 0:
            return DomainParts(host, public_suffix, None, "", section, False)
        registrable = ".".join(labels[suffix_start - 1:])
        subdomain = ".".join(labels[:suffix_start - 1])
        return DomainParts(host, public_suffix, registrable, subdomain, section, False)


@lru_cache(maxsize=1)
def default_list() -> PublicSuffixList:
    return PublicSuffixList(DATA_FILE.read_text(encoding="utf-8"))


@lru_cache(maxsize=4096)
def split_hostname(hostname: str) -> DomainParts:
    return default_list().split(hostname)


def registrable_domain(hostname: str) -> str | None:
    return split_hostname(hostname).registrable_domain
