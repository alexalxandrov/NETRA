from netra.core.vendor import OUIResolver, normalize_mac


def test_vendor_lookup_uses_local_manufacturer_prefix_database(tmp_path):
    db = tmp_path / "manuf"
    db.write_text(
        "00:11:22 Example Networks, Inc.\n"
        "00:11:22:33:00:00/28 Example Device Division\n",
        encoding="utf-8",
    )
    resolver = OUIResolver([db])
    assert resolver.lookup("00:11:22:aa:bb:cc") == "Example Networks, Inc."
    assert resolver.lookup("00-11-22-33-44-55") == "Example Device Division"
    assert resolver.vendor_count == 2


def test_invalid_or_multicast_mac_is_not_resolved(tmp_path):
    resolver = OUIResolver([])
    assert normalize_mac("not-a-mac") == ""
    assert resolver.lookup("ff:ff:ff:ff:ff:ff") == ""
