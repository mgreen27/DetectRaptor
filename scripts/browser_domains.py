"""Compile built-in browser indicators for Webhistory and Zone.Identifier."""

import csv
import io
import re
from textwrap import indent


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
