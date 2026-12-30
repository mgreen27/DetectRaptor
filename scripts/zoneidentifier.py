#!/usr/bin/python3
"""Build Zone.Identifier defaults from the shared browser CSV."""

from pathlib import Path

from base_functions import build_vql
from browser_domains import build_lookup_table, domain_pattern


if __name__ == '__main__':
    print('Building ZoneIdentifier IOC artifact')
    template = Path('../templates/ZoneIdentifier.template').read_text(encoding='utf-8')
    build_vql(build_lookup_table('../csv/WebBrowsers.csv'), template, '../vql/')
