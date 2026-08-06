"""Safely export nfcapd capture ranges through the installed nfdump binary."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import tempfile
from collections.abc import Iterable


def export_capture_range(
    capture_range: str,
    destination: str | Path,
    nfdump_binary: str = "nfdump",
    flow_filter: str | None = None,
) -> None:
    """Export an nfdump -R expression to NDJSON using an atomic destination write."""
    output = Path(destination)
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary_name: str | None = None
    command = [nfdump_binary, "-q", "-R", capture_range, "-o", "ndjson"]
    if flow_filter:
        command.append(flow_filter)
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=output.parent,
            prefix=f".{output.name}.",
            suffix=".tmp",
            delete=False,
        ) as stream:
            temporary_name = stream.name
            completed = subprocess.run(
                command,
                stdout=stream,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
        if completed.returncode != 0:
            detail = completed.stderr.strip() or f"exit status {completed.returncode}"
            raise RuntimeError(f"nfdump export failed: {detail}")
        os.replace(temporary_name, output)
    except Exception:
        if temporary_name:
            Path(temporary_name).unlink(missing_ok=True)
        raise


def export_capture_files(
    capture_files: Iterable[str | Path],
    destination: str | Path,
    nfdump_binary: str = "nfdump",
    flow_filter: str | None = None,
) -> None:
    """Export several closed capture files into one atomic NDJSON document."""
    files = [str(Path(path)) for path in capture_files]
    if not files:
        raise ValueError("At least one closed capture file is required.")
    output = Path(destination)
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=output.parent,
            prefix=f".{output.name}.",
            suffix=".tmp",
            delete=False,
        ) as stream:
            temporary_name = stream.name
            for capture_file in files:
                command = [nfdump_binary, "-q", "-r", capture_file, "-o", "ndjson"]
                if flow_filter:
                    command.append(flow_filter)
                completed = subprocess.run(
                    command,
                    stdout=stream,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=False,
                )
                if completed.returncode != 0:
                    detail = completed.stderr.strip() or f"exit status {completed.returncode}"
                    raise RuntimeError(f"nfdump export failed for {capture_file}: {detail}")
        os.replace(temporary_name, output)
    except Exception:
        if temporary_name:
            Path(temporary_name).unlink(missing_ok=True)
        raise
