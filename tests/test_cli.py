import pytest
from netra.cli import create_run_dir, private_target, write_potential_entry_points


@pytest.mark.parametrize("value,expected", [
    ("192.168.1.0/24", "192.168.1.0/24"),
    ("10.0.0.7", "10.0.0.7/32"),
    ("172.16.0.0/20", "172.16.0.0/20"),
])
def test_private_target_accepts_private_ip_and_cidr(value, expected):
    assert private_target(value) == expected


@pytest.mark.parametrize("value", [
    "example.com", "8.8.8.8", "192.168.0.0/16", "10.0.0.0/8", "",
    "192.168.1.1; id", "2001:4860:4860::8888",
])
def test_private_target_rejects_out_of_scope_or_invalid_targets(value):
    with pytest.raises(ValueError):
        private_target(value)


def test_private_target_rejects_oversized_private_range():
    with pytest.raises(ValueError):
        private_target("172.16.0.0/12")


def test_cli_module_does_not_import_qt():
    import sys
    assert "PySide6" not in sys.modules


def test_potential_entry_points_report_flags_exposed_admin_services(tmp_path):
    records = [{
        "address": "192.168.1.20",
        "services": [
            {"state": "open", "port": 23, "protocol": "tcp", "name": "telnet", "product": "BusyBox"},
            {"state": "open", "port": 443, "protocol": "tcp", "name": "https", "product": "nginx"},
            {"state": "closed", "port": 3389, "protocol": "tcp", "name": "ms-wbt-server"},
        ],
    }]
    write_potential_entry_points(records, tmp_path)
    report = (tmp_path / "potential_entry_points.txt").read_text()
    assert "192.168.1.20:23" in report
    assert "TELNET" in report
    assert "192.168.1.20:443" in report
    assert "192.168.1.20:3389" not in report

def test_create_run_dir_uses_visible_default_not_local(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("NETRA_OUTPUT_DIR", raising=False)

    result = create_run_dir()

    assert result.parent == tmp_path / "NETRA_Results"
    assert ".local" not in str(result)
    assert result.is_dir()
    assert result.stat().st_mode & 0o777 == 0o700
