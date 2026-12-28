#!/usr/bin/python3
"""Build Zone.Identifier defaults without changing the shared browser CSV."""

import csv
import io
from pathlib import Path
import re
from textwrap import indent

from base_functions import build_vql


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


if __name__ == '__main__':
    print('Building ZoneIdentifier IOC artifact')
    template = Path('../templates/ZoneIdentifier.template').read_text(encoding='utf-8')
    build_vql(build_lookup_table('../csv/WebBrowsers.csv'), template, '../vql/')
