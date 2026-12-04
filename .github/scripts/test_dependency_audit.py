"""Ensure an incomplete or unsuccessful audit cannot clear the CI gate."""

import json

import pytest

from check_dependency_audit import check_audit

PIP = {"name": "pip", "version": "26.3", "vulns": []}
SETUPTOOLS = {"name": "setuptools", "version": "84.2.1", "vulns": []}
INVENTORY = "pip==26.3\nsetuptools==84.2.1\n"


@pytest.mark.parametrize("pins, dependencies, expected", [
    (INVENTORY, [PIP, SETUPTOOLS], 0),
    (INVENTORY, [], 1),
    (INVENTORY, [PIP], 1),
    (INVENTORY, [PIP, SETUPTOOLS, SETUPTOOLS], 1),
    (INVENTORY, [PIP, {"name": "setuptools", "skip_reason": "not found"}], 1),
    (INVENTORY, [dict(PIP, vulns=[{"id": "test vulnerability"}]), SETUPTOOLS], 1),
    (INVENTORY, [dict(PIP, version="24.0"), SETUPTOOLS], 1),
    ("pip==26.3\n", [PIP], 1),
])
def test_audit_requires_clean_results_for_the_full_inventory(tmp_path, pins, dependencies, expected):
    inventory = tmp_path / "installed.txt"
    inventory.write_text(pins, encoding="utf-8")
    report = tmp_path / "audit.json"
    report.write_text(json.dumps({"dependencies": dependencies}), encoding="utf-8")

    assert check_audit(inventory, report) == expected
