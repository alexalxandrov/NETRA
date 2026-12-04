import pytest
from netra.core.targets import validate_target


def test_accepts_ip_and_cidr():
    assert validate_target("192.168.1.1") == "192.168.1.1"
    assert validate_target("192.168.1.9/24") == "192.168.1.0/24"


@pytest.mark.parametrize("value", ["example.com", "192.168.1.1;id", "", "10.0.0.1 && whoami"])
def test_rejects_non_ip_targets(value):
    with pytest.raises(ValueError):
        validate_target(value)
