import pytest
from netra.cli import private_target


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
