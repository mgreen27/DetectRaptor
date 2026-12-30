#!/usr/bin/python3
"""
This script converts PowerShell Eventlogs.csv rules to a Velociraptor
ISEAutoSave artifact.
"""

from eventlog_rules import build_eventlog_artifact
from psreadline import build_powershell_lookup_table

# set variables
template_vql = '../templates/ISEAutoSave.template'
ioc_csv = '../csv/Eventlogs.csv'
output_path = '../vql/'


if __name__ == "__main__":
    print('Building ISEAutoSave IOC artifact')

    lookup_table = build_powershell_lookup_table(ioc_csv)
    build_eventlog_artifact(template_vql, lookup_table, output_path)
