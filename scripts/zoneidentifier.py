#!/usr/bin/python3
"""Build Zone.Identifier defaults from the shared browser CSV."""

from pathlib import Path

from base_functions import build_vql
from browser_domains import build_lookup_table, domain_pattern, render_hosts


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
# A filename or filename* field may have whitespace before the next semicolon.
# Apostrophes can occur in a name or in the charset and language prefix.
# Stop at the next parameter or quote, including encoded %3B and %22.
ENCODED_BYTE = r"%(?:[014-9a-f][0-9a-f]|2[013-9a-f]|3[0-9ac-f])"
FILENAME_KEY = rf"filename(?:\*|%2A)?{WHITESPACE}*(?:=|%3D)"
FILENAME = (
    rf"(?:/[^?#]*)?\?(?:[^#]*(?:[&;]|%3B){WHITESPACE}*)?"
    rf"{FILENAME_KEY}"
    rf"""(?:[^#;&%"]|{ENCODED_BYTE})*"""
    rf"{EXTENSION}{WHITESPACE}+(?:;|%3B)"
)
HOST_URL_REGEX = rf"^[^:/?#]+://[^/?#]+(?:{DOWNLOAD}|{FILENAME})"


# A nested authority can contain encoded userinfo or label characters. Stop
# before encoded quotes, #, &, /, ; and ? just as for the literal delimiters.
AUTHORITY_BYTE = r"%(?:[014-9a-f][0-9a-f]|2[014589a-e]|3[0-9ac-e])"
QUERY_AUTHORITY = rf"(?::|%3a|=|%3d)(?:/|%2f){{2}}(?:[\w.@:+~,-]|{AUTHORITY_BYTE})+"
# A value may be a list of recipients. An explicit filename key still wins.
QUERY_EMAIL = (
    r"""[?&;][^?&;=#]*(?:=|%3d)(?:mailto:|["']|%22|%27)?"""
    r"[\w+.'%,@-]+(?:@|%40)(?:[\w-]+\.)+(?:com|zip|ws)\b"
)


def quoted_value(quote):
    # Consume escaped quotes before looking for the closing quote. Never
    # include a literal fragment in the value, even when a quote is missing.
    escaped_quote = rf"(?:\\|%5C){quote}"
    return rf"{quote}(?:{escaped_quote}|[^#])*?{quote}"


def render_template(template):
    template = render_hosts(template)
    double = quoted_value(r'(?:"|%22)')
    single = quoted_value(r"(?:'|%27)")
    assigned = rf"(?i)(?:=|%3D){WHITESPACE}*(?:{double}|{single})"
    return (template.replace('%host_url_regex%', HOST_URL_REGEX)
            .replace('%quoted_assignment%', assigned)
            .replace('%query_hosts%', f"(?i){QUERY_AUTHORITY}|{QUERY_EMAIL}")
            .replace('%filename_key%', rf"{WHITESPACE}*{FILENAME_KEY}"))


if __name__ == '__main__':
    print('Building ZoneIdentifier IOC artifact')
    template = Path('../templates/ZoneIdentifier.template').read_text(encoding='utf-8')
    build_vql(build_lookup_table('../csv/WebBrowsers.csv'), render_template(template), '../vql/')
