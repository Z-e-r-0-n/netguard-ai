from pathlib import Path
from types import SimpleNamespace

import pytest

from netguard_ai.capture import export_capture_files, export_capture_range


def test_capture_export_uses_argument_list_and_atomic_output(tmp_path: Path, monkeypatch):
    destination = tmp_path / "flows.ndjson"
    observed = {}

    def fake_run(command, stdout, stderr, text, check):
        observed["command"] = command
        stdout.write('{"type":"FLOW"}\n')
        return SimpleNamespace(returncode=0, stderr="")

    monkeypatch.setattr("netguard_ai.capture.subprocess.run", fake_run)
    export_capture_range(
        "/data/nfsen/live/default/nfcapd.1:nfcapd.2",
        destination,
        nfdump_binary="/usr/bin/nfdump",
        flow_filter="proto tcp",
    )

    assert observed["command"] == [
        "/usr/bin/nfdump",
        "-q",
        "-R",
        "/data/nfsen/live/default/nfcapd.1:nfcapd.2",
        "-o",
        "ndjson",
        "proto tcp",
    ]
    assert destination.read_text(encoding="utf-8") == '{"type":"FLOW"}\n'


def test_capture_export_removes_partial_output_on_failure(tmp_path: Path, monkeypatch):
    destination = tmp_path / "flows.ndjson"

    def fake_run(command, stdout, stderr, text, check):
        stdout.write("partial")
        return SimpleNamespace(returncode=1, stderr="bad capture range")

    monkeypatch.setattr("netguard_ai.capture.subprocess.run", fake_run)
    with pytest.raises(RuntimeError, match="bad capture range"):
        export_capture_range("bad", destination)

    assert not destination.exists()


def test_capture_files_are_combined_atomically(tmp_path: Path, monkeypatch):
    destination = tmp_path / "combined.ndjson"
    observed = []

    def fake_run(command, stdout, stderr, text, check):
        observed.append(command)
        stdout.write(f'{{"source":"{command[3]}"}}\n')
        return SimpleNamespace(returncode=0, stderr="")

    monkeypatch.setattr("netguard_ai.capture.subprocess.run", fake_run)
    export_capture_files([tmp_path / "one", tmp_path / "two"], destination)

    assert [command[2] for command in observed] == ["-r", "-r"]
    assert destination.read_text(encoding="utf-8").count("\n") == 2
