"""Offline tests: no network, no credentials. Run with:  python -m pytest -q tests"""
import json
import subprocess
import sys
from pathlib import Path

import pytest

import palogviewer

SCRIPT = Path(palogviewer.__file__)


def run(*args):
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, timeout=30)


def test_import_has_no_side_effects():
    assert callable(palogviewer.main) and palogviewer.COLUMNS


def test_compile_filter_ok():
    tree, queries = palogviewer.compile_filter("src host 192.0.2.25 and tcp dst port 443")
    assert tree is not None and queries


def test_compile_filter_collects_notes():
    notes = []
    palogviewer.compile_filter("host 192.0.2.25/24", notes)
    assert notes


@pytest.mark.parametrize("bad", ["", "host", "port 99999", "host not-an-ip", "tcp and"])
def test_compile_filter_rejects(bad):
    with pytest.raises(palogviewer.FilterError):
        palogviewer.compile_filter(bad)


def test_log_host_pattern():
    assert palogviewer.LOG_HOST_RE.fullmatch("eu.api.prismaaccess.com")
    assert not palogviewer.LOG_HOST_RE.fullmatch("evil.example.com")


def test_help_and_list_columns():
    assert run("--help").returncode == 0
    out = run("--list-columns")
    assert out.returncode == 0 and "time" in out.stdout.lower()


def test_explain_makes_no_api_call():
    out = run("host 192.0.2.25 and port 53", "--explain")
    assert out.returncode == 0 and out.stdout.strip()


def test_filter_starting_with_dash_after_double_dash():
    out = run("--explain", "--", "host 10.0.0.1")
    assert out.returncode == 0
