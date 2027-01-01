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
        r"^.*(?:\[ERROR\]|ERROR:|Compile regexp: error|error parsing regexp).*$",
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


def collect(artifact, *other_definitions, args=None):
    """Collect an artifact locally using only the supplied test definitions."""
    with tempfile.TemporaryDirectory() as directory:
        for definition in (artifact, *other_definitions):
            if definition.get("tools"):
                raise ValueError("Remove tool downloads and supply a local fixture")
            path = Path(directory) / (definition["name"] + ".yaml")
            path.write_text(yaml.safe_dump(definition, sort_keys=False), encoding="utf-8")
        arguments = [arg for key, value in (args or {}).items()
                     for arg in ("--args", f"{key}={value}")]
        return _run("--definitions", directory, "artifacts", "collect",
                    artifact["name"], *arguments)
