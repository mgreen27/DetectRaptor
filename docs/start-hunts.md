# Preview and create DetectRaptor hunts

`DetectRaptor.Server.StartHunts` previews the **standard** client artifacts by
default. Preview returns `Artifact`, `CostClass`, `Warning` and
`RunHunt = Only testing`. It creates no hunts. Existing automations that
previously relied on the broad default should review the new selection before
changing their arguments.

## Grouping artifacts

Each selected row creates a separate hunt with one artifact. If a notebook
needs results from multiple artifacts, select them together in a single
client collection or hunt. For example, collect MFT and Amcache together
for [exact path correlation](mft.md#compare-mft-and-amcache).

See [collection groups](README.md#preview-separate-hunts) for tested
preview filters covering RMM, file records, [PowerShell](README.md#powershell-collection-example)
and [running malware](README.md#running-malware-collection-example).
`ArtifactRegex` selects artifacts by name. Set artifact-specific options
such as `DetectionRegex` in a direct collection or hunt. The StartHunts
CSV reader uses the five columns listed below and ignores any others.

## Choose targets

1. Leave `TestTargeting=Y` and set `TargetCost`. Each class selects
   only the named class. Choose `all` to include every class.
2. Narrow the selection with `ArtifactRegex` and, if needed, a shorter
   `HuntList`. Both filters apply within the chosen class.
3. Check the preview for overlap warnings and confirm the intended resource
   limits. To create paused hunts, select `TestTargeting=N`. To start immediately,
   also select `JustRun`. Selecting `JustRun` alone leaves preview enabled.

| TargetCost | Current count | Typical checks |
| --- | ---: | --- |
| `standard` | 4 | Applications, network providers |
| `extended` | 14 | Amcache, Prefetch and BAM, browser history |
| `expensive` | 11 | Broad disk, event log and YARA scans |
| `all` | 29 | Every catalog client artifact |

For example, preview the combined Amcache driver check by choosing
`extended` and setting `ArtifactRegex` to
`^DetectRaptor\.Windows\.Detection\.LolDrivers$`. Selecting both the
combined check and either category-specific check can duplicate hits.
StartHunts warns on the overlapping rows and preserves the selection.
The separate driver file scan is an expensive check.

## Existing lists and automations

The five columns remain `Artifact,Tag,Timeout,CpuLimit,IopsLimit`. Blank
limits use artifact defaults. On every request the generated artifact looks
up the exact, case-sensitive artifact name in its embedded client catalog.
Extra CSV columns, including cost and execution settings, are ignored.
Unknown names and server artifacts are excluded even with `TargetCost=all`.

An automation that needs all previously available targets must now explicitly
set `TargetCost=all`. Preview first. Only set `TestTargeting=N` when ready to
create hunts. Leaving `JustRun` disabled creates paused hunts.

The UI offers `Y` and `N`. The CLI also accepts the legacy values `false`
and `False` to create hunts. All other values preview, including empty input,
`1`, `yes`, `y` and unrecognized strings, even with `JustRun=Y`.

## Maintenance

Edit [catalog/artifacts.csv](../catalog/artifacts.csv) to change reviewed
costs. Regenerate StartHunts last with `(cd scripts && python starthunts.py)`.
Both the editable default list and the internal cost lookup come from the
same catalog. [Offline regression tests](../tests/test_starthunts.py) replace
the hunt function with an inert dictionary and inspect the selected targets
and requested parameters.
