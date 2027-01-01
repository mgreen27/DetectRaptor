"""Run offline detection replays with synthetic sources and no server config."""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

import yaml


ROOT = Path(__file__).resolve().parents[1]
LOG_FOLDER = r"C:\Windows\System32\Winevt\Logs"
# The file that holds the synthetic events of each log.
LOG_FILES = {
    "security": "Security.evtx",
    "system": "System.evtx",
    "powershell": "Microsoft-Windows-PowerShell%4Operational.evtx",
    "sysmon": "Microsoft-Windows-Sysmon%4Operational.evtx",
    "defender": "Microsoft-Windows-Windows Defender%4Operational.evtx",
    "bits": "Microsoft-Windows-Bits-Client%4Operational.evtx",
}
configured = os.environ.get("VELOCIRAPTOR_BIN")
BINARY = shutil.which(configured or str(ROOT / "velociraptor"))
if configured and not BINARY:
    raise RuntimeError(f"VELOCIRAPTOR_BIN is not executable: {configured}")


def _run(*arguments):
    env = {k: v for k, v in os.environ.items() if not k.startswith("VELOCIRAPTOR_")}
    result = subprocess.run(
        [BINARY, "-v", *arguments, "--format=jsonl"], env=env,
        capture_output=True, text=True, timeout=60,
    )
    # Some runtime failures only appear in the verbose log, even with exit 0.
    errors = re.findall(
        r"^.*(?:\[ERROR\]|ERROR:|PermissionDenied|Compile regexp: error|error parsing regexp).*$",
        result.stderr, re.MULTILINE,
    )
    if result.returncode or errors:
        raise AssertionError(result.stderr[-6000:] or result.stdout)
    return [json.loads(line) for line in result.stdout.splitlines() if line.strip()]


def query(vql, **env):
    arguments = [arg for key, value in env.items() for arg in ("--env", f"{key}={value}")]
    return _run("query", *arguments, "\n" + vql)


def stub(name, parameters, rows):
    """Replace an upstream artifact with JSON rows. Avoid injecting values into VQL."""
    data = json.dumps(rows).replace("'", r"\u0027")
    return {
        "name": name,
        "parameters": [{"name": key} for key in parameters],
        "sources": [{"query": f"SELECT * FROM parse_json_array(data='''{data}''')"}],
    }


def evtx_hunter(events):
    """Replace EvtxHunter with synthetic events. Like the original, find files
    with the glob and the path filter first, then filter the events of each."""
    source = stub("Windows.EventLogs.EvtxHunter",
                  ["EvtxGlob", "PathRegex", "IdRegex", "IocRegex", "WhitelistRegex",
                   "DateAfter", "DateBefore", "VSSAnalysisAge"], events)
    source["sources"][0]["query"] = f"""
        LET Events <= {source["sources"][0]["query"]}
        LET Files = SELECT Name AS LogFile FROM glob(globs=expand(path=EvtxGlob), accessor=if(
                condition=int(int=VSSAnalysisAge) > 0, then='ntfs_vss', else='auto'))
            WHERE OSPath =~ PathRegex
        SELECT *, format(format='%v %v %v', args=[EventData, UserData, Message]) AS _Text
        FROM foreach(row=Files, query={{ SELECT * FROM Events WHERE Log = LogFile }})
        WHERE str(str=EventID) =~ IdRegex AND _Text =~ IocRegex
          AND NOT (WhitelistRegex AND _Text =~ WhitelistRegex)
    """
    return source


def collect_evtx(artifact, hunter, args=None, live=tuple(LOG_FILES.values()), shadow=None):
    """Collect an event log artifact with empty files in the Windows log folder.
    Shadow copies use their own accessor, so they can hold other files."""
    with tempfile.TemporaryDirectory() as directory:
        remappings = [
            {"type": "permissions", "permissions": [
                "COLLECT_CLIENT", "FILESYSTEM_READ", "FILESYSTEM_WRITE", "MACHINE_STATE"]},
            {"type": "shadow", "from": {"accessor": "data"}, "on": {"accessor": "data"}},
        ]
        for accessor, names in (("auto", live), ("ntfs_vss", live if shadow is None else shadow)):
            folder = Path(directory).resolve() / accessor
            folder.mkdir()
            for name in names:
                (folder / name).touch()
            remappings.append({
                "type": "mount", "from": {"accessor": "file", "prefix": str(folder)},
                "on": {"accessor": accessor, "prefix": LOG_FOLDER, "path_type": "windows"}})
        config = Path(directory) / "remap.yaml"
        config.write_text(yaml.safe_dump({"remappings": remappings}), encoding="utf-8")
        return collect(artifact, hunter, args=args, options=("--remap", str(config)))


def collect(artifact, *other_definitions, args=None, options=()):
    """Collect an artifact locally using only the supplied test definitions."""
    with tempfile.TemporaryDirectory() as directory:
        for definition in (artifact, *other_definitions):
            if definition.get("tools"):
                raise ValueError("Remove tool downloads and supply a local fixture")
            path = Path(directory) / (definition["name"] + ".yaml")
            path.write_text(yaml.safe_dump(definition, sort_keys=False), encoding="utf-8")
        arguments = [arg for key, value in (args or {}).items()
                     for arg in ("--args", f"{key}={value}")]
        return _run(*options, "--definitions", directory, "artifacts", "collect",
                    artifact["name"], *arguments)
