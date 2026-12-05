import json
import sys

from netra.core.toolbox import TOOL_CATALOG, collect_tool_inventory, run_logged_command


def test_tool_catalog_has_no_small_fixed_tool_limit():
    assert len(TOOL_CATALOG) >= 30
    assert {item[2] for item in TOOL_CATALOG} <= {"automatic", "approved", "manual-only"}


def test_inventory_writes_visible_text_and_json_reports(tmp_path, monkeypatch):
    monkeypatch.setattr("netra.core.toolbox.shutil.which", lambda _name: None)
    result = collect_tool_inventory(tmp_path)

    assert result["catalog_entries"] == len(TOOL_CATALOG)
    assert result["available"] == 0
    assert (tmp_path / "tool_inventory.txt").exists()
    payload = json.loads((tmp_path / "tool_inventory.json").read_text())
    assert payload["catalog_entries"] >= 30
    assert len(payload["tools"]) == len(TOOL_CATALOG)


def test_logged_command_captures_stdout_stderr_and_metadata(tmp_path):
    output = tmp_path / "probe.txt"
    rc = run_logged_command(
        [sys.executable, "-c", "import sys; print('OUT'); print('ERR', file=sys.stderr)"],
        output,
        timeout=10,
        label="unit-test",
    )

    assert rc == 0
    assert "OUT" in output.read_text()
    assert "ERR" in (tmp_path / "probe.stderr.txt").read_text()
    metadata = json.loads((tmp_path / "probe.debug.txt").read_text())
    assert metadata["exit_code"] == 0
    assert metadata["duration_seconds"] >= 0
    assert metadata["label"] == "unit-test"
    assert (tmp_path / "tool_debug.jsonl").exists()

def test_execution_matrix_distinguishes_executed_manual_and_missing_tools(tmp_path):
    import json
    from netra.core.toolbox import write_tool_execution_matrix

    inventory = {
        "tools": [
            {"name": "nmap", "category": "Network", "policy": "approved",
             "status": "AVAILABLE", "path": "/usr/bin/nmap"},
            {"name": "hydra", "category": "Credentials", "policy": "manual-only",
             "status": "AVAILABLE", "path": "/usr/bin/hydra"},
            {"name": "missing-tool", "category": "Other", "policy": "automatic",
             "status": "MISSING", "path": ""},
        ]
    }
    (tmp_path / "tool_inventory.json").write_text(json.dumps(inventory))
    (tmp_path / "tool_debug.jsonl").write_text(
        json.dumps({"label": "nmap_scan", "command": ["nmap", "-sn", "192.168.1.0/24"]}) + "\n"
    )

    counts = write_tool_execution_matrix(tmp_path)
    report = (tmp_path / "tool_execution_matrix.txt").read_text()

    assert counts["EXECUTED"] == 1
    assert counts["MANUAL_ONLY"] == 1
    assert counts["MISSING"] == 1
    assert "nmap" in report and "EXECUTED" in report
    assert "hydra" in report and "MANUAL_ONLY" in report
    assert "missing-tool" in report and "MISSING" in report
