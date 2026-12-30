#!/usr/bin/python3
"""Build the EVTX artifact with the complete event log detection table."""

from pathlib import Path

from eventlog_rules import build_eventlog_artifact


if __name__ == "__main__":
    print("Building BulkEvtx IOC artifact")
    table = Path("../csv/Eventlogs.csv").read_text(encoding="utf-8")
    build_eventlog_artifact("../templates/Evtx.template", table, "../vql/")
