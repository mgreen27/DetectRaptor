"""Replay driver target selection and full-file hashing without Windows or live WMI."""

import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest

import yaml

from native_vql import BINARY, ROOT, collect, query


def driver_fixture(digest):
    template = (ROOT / "templates" / "YaraLolDrivers.template").read_text(encoding="utf-8")
    index = {digest: [{"Rule": "LOLDrivers_fixture", "Meta": {
        "source": "yaml/fixture.yaml", "category": "malicious",
        "digest_type": "raw-file-SHA256", "hash": digest,
    }}]}
    encoded = base64.b64encode(gzip.compress(json.dumps(index).encode())).decode()
    return yaml.safe_load(template.replace("%digest_index%", encoded))


@unittest.skipUnless(BINARY, "Set VELOCIRAPTOR_BIN for native replay")
class DriverTargetTests(unittest.TestCase):
    def driver_dirs(self, services):
        exports = yaml.safe_load((ROOT / "vql/LolDriversYara.yaml").read_text())["export"]
        rows = query(exports + """
            SELECT FolderGlob FROM DriverDirs(
                Services={ SELECT * FROM parse_json_array(data=ServicesJSON) },
                WinDir=WindowsDirectory)
        """, ServicesJSON=json.dumps([{"PathName": p} for p in services]),
                     WindowsDirectory=r"C:\Windows")
        return [r["FolderGlob"] for r in rows]

    def test_drive_root_preserves_sibling_scan_and_rejects_wildcards(self):
        services = [
            r'C:\Root.sys', r'"C:\ROOT.sys"', r'\??\D:\Second Driver.sys',
            r'C:\{GUID}\found.sys', r'C:\[test]\driver.sys', r'D:\{driver}.sys',
            'C:/Vendor/driver.sys', r'E:\*.sys', r'E:\driver?.sys', r'E:\**\driver.sys',
            r'E:\..\root.sys', r'E:\Vendor\..\root.sys', r'E:\Vendor\*', 'E:\\',
            r'\\host\share\a.sys',
        ]
        self.assertCountEqual(self.driver_dirs(services), [
            'c:/*', 'd:/*', r'c:\{guid}/*', r'c:\[test]/*', r'c:\vendor/*',
        ])

    def test_redundant_separators_and_current_directories_preserve_wmi_targets(self):
        services = [
            r'C:\Two\\driver.sys', r'C:\\Three\driver.sys', r'C:\Four\.\driver.sys',
            r'"C:\.\.\\Five\.\.\driver.sys"', r'D:\\.\root.sys',
            r'%SystemRoot%\\.\Drivers\\test.sys', r'\??\E:\.\Tools\\test.sys',
            # Equivalent spellings of the same directory must share one scan.
            'F:/Vendor//./first.sys', r'f:\vendor\second.sys',
        ]
        self.assertCountEqual(self.driver_dirs(services), [
            r'c:\two/*', r'c:\three/*', r'c:\four/*', r'c:\five/*', 'd:/*',
            r'c:\windows\drivers/*', r'e:\tools/*', r'f:\vendor/*',
        ])

    def test_path_normalization_cannot_broaden_wmi_targets(self):
        self.assertEqual(self.driver_dirs([
            r'\\host\\share\.\a.sys', r'\\?\UNC\host\share\driver.sys',
            r'\Device\HarddiskVolume3\\.\a.sys', r'\\SystemRoot\.\a.sys',
            r'C:.\relative.sys', r'C:\.\..\driver.sys', r'C:\A\\..\\driver.sys',
            r'C:\A\ .\driver.sys', r'C:\A\...\driver.sys', r'C:\A\ \driver.sys',
            r'C:\A\.\*.sys', r'C:\\A\?.sys', r'C:\A\.', 'C:\\A\\.\\', 'C:\\\\',
        ]), [])

    def test_literal_wmi_targets_never_expand_to_other_paths(self):
        content = b"fixture"
        artifact = driver_fixture(hashlib.sha256(content).hexdigest())
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            for name in ("driver.sys", "sibling.sys", "nested/other.sys",
                         "[test]/a.sys", "t/a.sys", "{one,two}/b.sys", "one/b.sys"):
                path = root / name
                path.parent.mkdir(exist_ok=True)
                path.write_bytes(content)

            # Replay the resolved WMI targets on the host's filesystem.
            targets = ["", "[test]", "{one,two}"]
            if os.name != "nt":  # Creating Windows symlinks can require privileges.
                (root / "{link}").symlink_to(root / "nested", target_is_directory=True)
                (root / "{ancestor}").symlink_to(root, target_is_directory=True)
                targets.extend(["{link}", "{ancestor}/nested"])
            data = json.dumps([{"FolderGlob": str(root / name) + "/*"} for name in targets])
            source = artifact["sources"][0]
            vql = source["query"]
            source["query"] = (
                "LET driver_dirs <= SELECT * FROM parse_json_array(data='''"
                + data.replace("'", r"\u0027") + "''')\n" + vql[vql.index("LET patterns ="):]
            )
            hits = collect(artifact)
            self.assertCountEqual([Path(r["OSPath"]).relative_to(root).as_posix() for r in hits], [
                "driver.sys", "sibling.sys", "[test]/a.sys", "{one,two}/b.sys",
            ])
            custom = 'rule Fixture : sample { strings: $a = "fixture" condition: $a }'
            hits = collect(artifact, args={"CustomYara": custom})
            self.assertCountEqual([Path(r["OSPath"]).relative_to(root).as_posix() for r in hits],
                                  ["driver.sys", "sibling.sys", "[test]/a.sys"])
            for row in hits:
                self.assertEqual((row["Rule"], row["Tags"], row["HitOffset"]),
                                 ("Fixture", ["sample"], 0))

    def test_hash_reads_beyond_native_default_limit(self):
        # A sparse fixture plus a sentinel byte distinguishes whole-file hashes
        # from both a truncated digest and no digest on older/newer engines.
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory).resolve() / "large.sys"
            block = bytes(1024 * 1024)
            digest = hashlib.sha256()
            for _ in range(101):
                digest.update(block)
            digest.update(b"!")
            with file.open("wb") as stream:
                stream.seek(101 * len(block))
                stream.write(b"!")
            hits = collect(driver_fixture(digest.hexdigest()), args={"CustomTargetGlob": file})
            self.assertEqual([(r["OSPath"], r["Size"], r["Meta"]["hash"]) for r in hits],
                             [(str(file), file.stat().st_size, digest.hexdigest())])
