#!/usr/bin/env python3
"""Build deterministic positive cases for every applicable MFT and Amcache rule."""

import argparse
import csv
import ntpath
import re
from pathlib import Path

import replay_mft

try:
    from re import _constants as CONSTANTS
    from re import _parser as PARSER
except ImportError:  # Python 3.10 compatibility
    import sre_constants as CONSTANTS
    import sre_parse as PARSER


REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_RULES = REPO_ROOT / "csv" / "MFT.csv"
DEFAULT_OUTPUT = REPO_ROOT / "csv" / "MFT_Replay_Coverage.csv"

REPEAT_OPERATIONS = (
    CONSTANTS.MAX_REPEAT,
    CONSTANTS.MIN_REPEAT,
    *(
        (CONSTANTS.POSSESSIVE_REPEAT,)
        if hasattr(CONSTANTS, "POSSESSIVE_REPEAT")
        else ()
    ),
)

FIELDS = (
    "RuleID", "CaseID", "Artifact", "EntryType", "FileName", "OSPath",
    "Verified", "AdditionalRuleIDs",
)


def _category_witness(category):
    return {
        CONSTANTS.CATEGORY_DIGIT: "0",
        CONSTANTS.CATEGORY_NOT_DIGIT: "A",
        CONSTANTS.CATEGORY_SPACE: " ",
        CONSTANTS.CATEGORY_NOT_SPACE: "A",
        CONSTANTS.CATEGORY_WORD: "A",
        CONSTANTS.CATEGORY_NOT_WORD: "-",
        CONSTANTS.CATEGORY_LINEBREAK: "\n",
        CONSTANTS.CATEGORY_NOT_LINEBREAK: "A",
    }.get(category, "A")


def _character_class_witness(items):
    negated = False
    excluded = set()
    for operation, argument in items:
        if operation is CONSTANTS.NEGATE:
            negated = True
        elif operation is CONSTANTS.LITERAL:
            if negated:
                excluded.add(chr(argument))
            else:
                return chr(argument)
        elif operation is CONSTANTS.RANGE:
            return chr(argument[0])
        elif operation is CONSTANTS.CATEGORY:
            return _category_witness(argument)
    if negated:
        for candidate in "A0_-z":
            if candidate not in excluded:
                return candidate
    return "A"


def _build_witness(sequence, groups):
    output = ""
    for operation, argument in sequence:
        if operation is CONSTANTS.LITERAL:
            output += chr(argument)
        elif operation is CONSTANTS.NOT_LITERAL:
            output += "A" if argument != ord("A") else "B"
        elif operation is CONSTANTS.ANY:
            output += "A"
        elif operation is CONSTANTS.IN:
            output += _character_class_witness(argument)
        elif operation is CONSTANTS.BRANCH:
            output += _build_witness(argument[1][0], groups)
        elif operation is CONSTANTS.SUBPATTERN:
            value = _build_witness(argument[-1], groups)
            output += value
            if argument[0]:
                groups[argument[0]] = value
        elif operation in REPEAT_OPERATIONS:
            output += (
                _build_witness(argument[2], groups) * argument[0])
        elif operation is CONSTANTS.CATEGORY:
            output += _category_witness(argument)
        elif operation is CONSTANTS.GROUPREF:
            output += groups.get(argument, "A")
        elif operation in (
                CONSTANTS.AT,
                CONSTANTS.ASSERT,
                CONSTANTS.ASSERT_NOT):
            continue
        else:
            raise ValueError(
                f"Unsupported regex operation {operation!r}")
    return output


def regex_witness(pattern):
    """Return a deterministic string matched by the supplied Python regex."""
    value = _build_witness(PARSER.parse(pattern, 0), {})
    if not re.search(pattern, value, re.IGNORECASE):
        raise ValueError(
            f"Unable to generate witness for regex {pattern!r}")
    return value


def path_witness(rule, filename):
    # A path expression can describe a directory, a complete path, or just
    # a prefix of a filename. Test the basename of each completed path.
    if filename.startswith(".") and re.search(
            rule["KeywordRegex"], "Replay" + filename, re.IGNORECASE):
        filename = "Replay" + filename
    witness = ("C:\\Replay\\" if rule["PathRegex"] == "."
               else regex_witness(rule["PathRegex"]))
    if witness.startswith("\\"):
        witness = "C:" + witness
    elif not re.match(r"^[A-Za-z]:\\", witness):
        witness = rf"C:\Replay\{witness}"

    candidates = (
        witness,
        ntpath.join(ntpath.dirname(witness), filename),
        ntpath.join(witness, filename),
    )
    for candidate in candidates:
        basename = ntpath.basename(candidate)
        if not basename or not re.search(
                rule["KeywordRegex"], basename, re.IGNORECASE):
            continue
        if not re.match(r"^[A-Za-z]:\\", candidate):
            continue
        if any(not part or part.endswith((" ", "."))
               or re.search(r'[<>:"/|?*\x00-\x1f]', part)
               for part in candidate[3:].split("\\")):
            continue
        if not re.search(rule["PathRegex"], candidate, re.IGNORECASE):
            continue
        if (rule["IgnoreRegex"]
                and re.search(
                    rule["IgnoreRegex"], candidate, re.IGNORECASE)):
            continue
        return candidate
    raise ValueError(
        f"Unable to create a consistent filename and path for {rule['RuleID']}")


def build_coverage(rules):
    output = []
    for rule in rules:
        if rule["KeywordRegex"] == ".":
            raise ValueError(f"Both artifact queries exclude {rule['RuleID']} with KeywordRegex '.'")
        artifacts = [name for name in ("MFT", "Amcache")
                     if replay_mft.rule_applies_to_artifact(rule, name)]
        if not artifacts:
            raise ValueError(f"No applicable artifact for {rule['RuleID']}")
        path = path_witness(rule, regex_witness(rule["KeywordRegex"]))
        for artifact in artifacts:
            # Keep existing CaseIDs stable when adding the second source.
            case_id = f"COVERAGE-{rule['RuleID']}"
            if artifact != artifacts[0]:
                case_id += "-" + artifact
            case = {
                "RuleID": rule["RuleID"],
                "CaseID": case_id,
                "Artifact": artifact,
                "EntryType": "File" if rule["EntryType"] == "Any" else rule["EntryType"],
                "FileName": ntpath.basename(path),
                "OSPath": path,
            }
            matches = replay_mft.replay(rules, [case])
            matched_ids = [row["RuleID"] for row in matches]
            case["Verified"] = str(rule["RuleID"] in matched_ids)
            case["AdditionalRuleIDs"] = "|".join(
                item for item in matched_ids if item != rule["RuleID"])
            output.append(case)
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rules", type=Path, default=DEFAULT_RULES)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()

    rules = replay_mft.read_csv(args.rules)
    coverage = build_coverage(rules)
    failed = [row for row in coverage if row["Verified"] != "True"]
    if not failed:
        replay_mft.write_csv(args.output, FIELDS, coverage)
    print(
        f"Generated {len(coverage)} replay coverage rows; "
        f"failed={len(failed)}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
