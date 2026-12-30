"""Generate standalone artifacts from the shared event log detection sources."""

from pathlib import Path
from textwrap import indent

from base_functions import build_vql


def build_eventlog_artifact(template_path, table, output_dir):
    path = Path(template_path)
    template = path.read_text(encoding="utf-8")
    if template.count("%unique_hits%") != 1:
        raise ValueError(f"Expected one %unique_hits% marker in {path}")
    helpers = path.with_name("unique_hits.vql").read_text(encoding="utf-8").rstrip()
    template = template.replace("%unique_hits%", indent(helpers, "      "))
    build_vql(indent(table, "        "), template, output_dir)
