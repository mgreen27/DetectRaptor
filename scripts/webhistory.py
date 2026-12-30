#!/usr/bin/python3
"""Build Webhistory artifacts from the shared browser CSV."""

from pathlib import Path

from base_functions import build_vql
from browser_domains import build_lookup_table, render_hosts


if __name__ == "__main__":
    print('Building Webhistory IOC artifacts')
    table = build_lookup_table('../csv/WebBrowsers.csv')
    for name in ('Webhistory', 'WebhistoryMacos', 'WebhistoryLinux'):
        template = Path(f'../templates/{name}.template').read_text(encoding='utf-8')
        build_vql(table, render_hosts(template), '../vql/')
