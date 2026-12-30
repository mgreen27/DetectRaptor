#!/usr/bin/python3
"""Build Zone.Identifier defaults from the shared browser CSV."""

from pathlib import Path

from base_functions import build_vql
from browser_domains import build_lookup_table, domain_pattern


# Use the same extension list for ordinary URLs and Content-Disposition filenames.
EXTENSION = (
    r"\.(exe|dll|sys|drv|pif|com|scr|cpl|(?:zip|7z)(?:\.[0-9]{3})?|vhd|vhdx|iso|"
    r"msi|msix|msixbundle|jar|hta|bat|cmd|vb|vbs|vbe|js|jse|ws|wsf|wsc|wsh|ps1|"
    r"ps1xml|scf|lnk|reg|doc|docx|xls|xlsx|xlsb|ppt|pptx|docm|dotm|xlsm|xltm|"
    r"xlam|pptm|potm|ppam|ppsm|sldm)"
)
WHITESPACE = r"(?:[ \t+]|%20|%09)"
DOWNLOAD = (
    rf"[/?][^#]*{EXTENSION}(?:/download)?/?"
    rf"""(?:(?:["']|%22|%27){WHITESPACE}*)?(?:[?#&;]|%3B|[ \t\x00]*$)"""
)
# A semicolon inside a quoted name is data. Keep quotes and parameter
# delimiters out of unquoted values, including %22, %27 and %3B.
ENCODED_BYTE = r"%(?:[014-9a-f][0-9a-f]|2[013-689a-f]|3[0-9ac-f])"
FILENAME = (
    rf"(?:/[^?#]*)?\?(?:[^#]*(?:[&;]|%3B){WHITESPACE}*)?filename(?:=|%3D)"
    rf"""(?:[^#;&%"']|{ENCODED_BYTE})*"""
    rf"{EXTENSION}{WHITESPACE}+(?:;|%3B)"
)
HOST_URL_REGEX = rf"^[^:/?#]+://[^/?#]+(?:{DOWNLOAD}|{FILENAME})"


if __name__ == '__main__':
    print('Building ZoneIdentifier IOC artifact')
    template = Path('../templates/ZoneIdentifier.template').read_text(encoding='utf-8')
    build_vql(build_lookup_table('../csv/WebBrowsers.csv'),
              template.replace('%host_url_regex%', HOST_URL_REGEX), '../vql/')
