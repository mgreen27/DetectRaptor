# Offline regression corpus v1

The 4,381 cases include the established 3,516 checks, 112 related command
cases, 426 structured command cases, 159 rendered EVTX cases and 168
filename checks. A case is one artifact and input, or one event ID and
rule in a specified grouping mode. Counts include repeated inputs across
artifacts. The fixtures are inert text. No command in them is executed.

| Input | Expected detections | Expected quiet |
| --- | ---: | ---: |
| commands.jsonl | 511 | 659 |
| downloads.csv | 1,131 | 1,912 |
| event_ids.csv | 18 | 150 |
| Total | 1,660 | 2,721 |

[The replay](../../test_regression_corpus.py) pins the three SHA-256
digests. Run the following from the repository root with a local binary.

```bash
VELOCIRAPTOR_BIN=/path/to/velociraptor python -m unittest discover -s tests -p 'test_regression_corpus.py' -v
```

Full test discovery also exercises the separate feed-history and release
guards, custom regex composition, installed-product attribution and other
native regressions. Keep v1 unchanged. Add focused tests for new findings
and review any replacement corpus as a separate version. Keep ambiguous
examples outside the acceptance counts until the expected behavior is
reviewed. Never derive expected outcomes from a candidate release.
