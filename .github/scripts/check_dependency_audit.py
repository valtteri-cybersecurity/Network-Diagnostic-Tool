"""Verify that the vulnerability audit covered every pinned installed dependency."""

import argparse
import json
from pathlib import Path


def _name(value: str) -> str:
    name = value.lower().replace("_", "-").replace(".", "-")
    while "--" in name:
        name = name.replace("--", "-")
    return name


def check_audit(inventory: Path, report: Path) -> int:
    try:
        expected = {}
        for line in inventory.read_text(encoding="utf-8").splitlines():
            name, marker, version = line.partition("==")
            key = _name(name)
            if not marker or not name or not version or key in expected:
                raise ValueError(f"invalid or duplicate inventory pin: {line}")
            expected[key] = version
        if not {"pip", "setuptools"} <= expected.keys():
            raise ValueError("the inventory must include pip and setuptools")

        dependencies = json.loads(report.read_text(encoding="utf-8"))["dependencies"]
        if type(dependencies) is not list:
            raise ValueError("audit dependencies must be a list")
        for dependency in dependencies:
            name = _name(dependency["name"])
            version = dependency["version"]
            if name not in expected or expected.pop(name) != version:
                raise ValueError(f"unexpected, duplicate or wrong-version audit result: {name}=={version}")
            if dependency.get("skip_reason") or dependency["vulns"] != []:
                raise ValueError(f"audit did not clear {name}=={version}: {dependency}")
        if expected:
            raise ValueError(f"missing audit results: {', '.join(sorted(expected))}")
    except (OSError, ValueError, AttributeError, KeyError, TypeError) as error:
        print(f"Dependency audit check failed: {error}")
        return 1

    print(f"{len(dependencies)} installed dependencies audited, including pip and setuptools.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    return check_audit(args.inventory, args.report)


if __name__ == "__main__":
    raise SystemExit(main())
