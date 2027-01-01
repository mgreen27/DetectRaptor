"""Embed the shared RE2 prefilter in standalone artifact queries."""

from pathlib import Path
from textwrap import indent


def render_prefilter(template):
    marker = "%regex_prefilter%"
    if template.count(marker) != 1:
        raise ValueError(f"Expected one {marker} marker in the artifact template")
    helper = Path(__file__).resolve().parents[1] / "templates/regex_prefilter.vql"
    return template.replace(marker, indent(helper.read_text(encoding="utf-8").rstrip(), " " * 6))
