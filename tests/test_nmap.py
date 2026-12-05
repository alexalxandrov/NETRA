from netra.core.nmap import parse_nmap_xml


def test_parse_nmap_host_and_services():
    xml = '''<?xml version="1.0"?>
    <nmaprun>
      <host><status state="up"/>
        <address addr="192.0.2.5" addrtype="ipv4"/>
        <address addr="aa:bb:cc:dd:ee:ff" addrtype="mac" vendor="Example Vendor"/>
        <hostnames><hostname name="lab-host" type="PTR"/></hostnames>
        <os><osmatch name="Linux 6.x" accuracy="95"/></os>
        <ports><port protocol="tcp" portid="443"><state state="open"/>
          <service name="https" product="Example HTTP" version="2.0"/>
        </port></ports>
      </host>
      <host><status state="down"/><address addr="192.0.2.9" addrtype="ipv4"/></host>
    </nmaprun>'''
    hosts = parse_nmap_xml(xml)
    assert len(hosts) == 1
    assert hosts[0]["address"] == "192.0.2.5"
    assert hosts[0]["mac"] == "aa:bb:cc:dd:ee:ff"
    assert hosts[0]["hostname"] == "lab-host"
    assert hosts[0]["os_guess"] == "Linux 6.x"
    assert hosts[0]["services"][0]["port"] == 443
    assert hosts[0]["services"][0]["name"] == "https"


def test_invalid_nmap_xml_is_reported():
    import pytest
    with pytest.raises(ValueError):
        parse_nmap_xml("<nmaprun>")
