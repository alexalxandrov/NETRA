import ipaddress


def validate_target(value: str) -> str:
    """Accept only literal IP addresses or CIDR networks; never hostnames or shell syntax."""
    value = value.strip()
    if not value or any(ch.isspace() for ch in value):
        raise ValueError("invalid target")
    try:
        if "/" in value:
            return str(ipaddress.ip_network(value, strict=False))
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise ValueError("invalid target") from exc
