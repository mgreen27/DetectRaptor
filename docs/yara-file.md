# File YARA

[YaraFile.yaml](../vql/YaraFile.yaml) is the static client definition.
The [weekly file job](../.github/workflows/YaraFile.yaml) generates its
three rule bundles. The release builder pins the tool URLs and hashes.

The query selects the platform tool and reads its gzip contents into
`RuleText` once per collection. VQL's `<=` evaluates the read immediately,
including when the target glob returns no files. The text stays in the
collection scope. The existing uncompressed read limits are 30,000,000 bytes
on Windows, 2,000,000 on Linux and 1,000,000 on macOS.

Each regular file selected by `PathGlob` still gets an individual `yara()`
call. `NumberOfHits` applies to each matching rule of a file.
`ContextBytes` controls the returned context. Symlinks are excluded, and
uploads require `UploadHits`.

Newer Velociraptor clients count the hits of all rules together and stop at
`number`. The query checks the plugin version, reads up to 100,000 hits per
file there and keeps the first `NumberOfHits` of each rule. The webshell and
process scans do the same. [The hit tests](../tests/test_yara_hits.py) run
all five scans on a file that matches three rules.

## Validating future bundles

The query passes the target path as the external YARA variable `filepath`.
In local tests on Velociraptor 0.76.1 and 0.77.3 for macOS, an inert rule
using this variable in its condition reused the first file's value across
files with the same compiled rules. This also occurred before the gzip read
was moved. The audited bundles did not use this variable in conditions.
If adding such a rule, test multiple files in both orders on each supported
engine before relying on path-specific results.

[The regression tests](../tests/test_yarafile_cache.py) use local inert gzip
fixtures and count read evaluations in the native query. They simulate the
platform, download and upload endpoints. They exercise real filesystem
globbing, decompression and YARA matching.
