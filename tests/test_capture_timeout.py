import sys
import time

from netra.core.fieldrun import Report


def test_stream_command_enforces_capture_deadline_and_escalates_stop(tmp_path):
    report = Report(tmp_path / "report.txt")
    started = time.monotonic()
    try:
        rc = report.stream_command(
            "bounded capture test",
            [sys.executable, "-c", "import time; time.sleep(10)"],
            timeout=0.25,
            interrupt_on_timeout=True,
            interrupt_grace_seconds=0.15,
            terminate_grace_seconds=0.15,
            kill_grace_seconds=0.1,
        )
    finally:
        report.close()

    elapsed = time.monotonic() - started
    assert elapsed < 2.0
    assert "duration/timeout limit reached" in (tmp_path / "report.txt").read_text(encoding="utf-8")
    assert rc != 0 or elapsed < 1.0


def test_stream_command_kills_descendant_that_keeps_capture_pipe_open(tmp_path):
    report = Report(tmp_path / "report.txt")
    started = time.monotonic()
    script = (
        "import os,time; "
        "pid=os.fork(); "
        "time.sleep(10) if pid == 0 else None"
    )
    try:
        report.stream_command(
            "capture child pipe timeout test",
            [sys.executable, "-c", script],
            timeout=0.25,
            interrupt_on_timeout=True,
            interrupt_grace_seconds=0.15,
            terminate_grace_seconds=0.15,
            kill_grace_seconds=0.1,
        )
    finally:
        report.close()
    assert time.monotonic() - started < 2.0
