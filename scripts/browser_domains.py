"""Compile built-in browser indicators for Webhistory and Zone.Identifier."""

import csv
import io
import json
import re
import string
from pathlib import Path
from textwrap import indent

from regex_prefilter import render_prefilter


# Accept DNS names, alternative names and simple alternative labels such as
# (raw|objects).githubusercontent.com. Pass other expressions through as regex.
LABEL = r'(?:[a-zA-Z0-9-]+|\([a-zA-Z0-9-]+(?:\|[a-zA-Z0-9-]+)+\))'
HOST = rf'{LABEL}(?:\.{LABEL})+'
HOSTS = re.compile(rf'{HOST}(?:\|{HOST})*')


def domain_pattern(value):
    """Match complete hosts and their subdomains at DNS label boundaries."""
    hostname = value.replace(r'\.', '.')
    if not HOSTS.fullmatch(hostname):
        return value
    return r'(?:^|\.)(?:' + hostname.replace('.', r'\.') + r')$'


def render_hosts(template):
    """Embed the same hostname handling in all browser and Zone artifacts."""
    template = render_prefilter(template)
    marker = "%host_helpers%"
    if template.count(marker) != 1:
        raise ValueError(f"Expected one {marker} marker in browser template")
    helpers = Path(__file__).resolve().parents[1] / "templates/browser_host.vql"
    width_map = {chr(ord(c) + 0xFEE0): c for c in string.ascii_letters + string.digits + "-_."}
    width_map.update({"。": ".", "｡": "."})
    body = helpers.read_text(encoding="utf-8").rstrip().replace(
        "%width_map%", json.dumps(width_map, ensure_ascii=False, separators=(",", ":")))
    return template.replace(marker, indent(body, " " * 6))


def build_lookup_table(filename):
    output = io.StringIO()
    with open(filename, newline='', encoding='utf-8') as source:
        reader = csv.DictReader(source)
        writer = csv.DictWriter(output, fieldnames=reader.fieldnames, lineterminator='\n')
        writer.writeheader()
        for row in reader:
            row['DomainRegex'] = domain_pattern(row['DomainRegex'])
            writer.writerow(row)
    return indent(output.getvalue(), ' ' * 8)
