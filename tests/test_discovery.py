from netra.core.fieldrun import (
    parse_arp_scan_stdout,
    parse_fping_alive_stdout,
)


def test_fping_alive_parser_accepts_only_single_alive_ip_lines():
    stdout = """192.168.0.1
192.168.0.6
192.168.0.8
ICMP Host Unreachable from 192.168.0.6 for ICMP Echo sent to 192.168.0.2
192.168.0.3 is unreachable
"""
    assert parse_fping_alive_stdout(stdout, "192.168.0.0/24") == {
        "192.168.0.1", "192.168.0.6", "192.168.0.8"
    }


def test_fping_parser_rejects_out_of_scope_and_ipv6_addresses():
    stdout = "192.168.0.1\n192.168.1.1\n2001:db8::1\ninvalid\n"
    assert parse_fping_alive_stdout(stdout, "192.168.0.0/24") == {"192.168.0.1"}


def test_arp_scan_parser_requires_a_valid_mac_and_scope():
    stdout = """Interface: wlan0, type: EN10MB, MAC: aa:bb:cc:dd:ee:ff
192.168.0.1  00:11:22:33:44:55  Router Vendor
192.168.0.6  aa:bb:cc:dd:ee:ff  Workstation Vendor
192.168.1.7  aa:bb:cc:dd:ee:ff  Outside scope
192.168.0.2  not-a-mac  Invalid record
"""
    assert parse_arp_scan_stdout(stdout, "192.168.0.0/24") == {
        "192.168.0.1", "192.168.0.6"
    }


def test_targets_sniffer_parser_keeps_only_addresses_inside_approved_scopes():
    from netra.core.fieldrun import parse_targets_sniffer_xml

    xml = """<nmaprun><prescript><script id="targets-sniffer"
      output="Sniffed addresses:&#10;192.168.0.8&#10;192.168.0.9&#10;8.8.8.8&#10;10.0.0.4"/></prescript></nmaprun>"""
    accepted, rejected = parse_targets_sniffer_xml(
        xml, ["192.168.0.0/24", "10.0.0.0/24"]
    )
    assert accepted == {"192.168.0.8", "192.168.0.9", "10.0.0.4"}
    assert rejected == 1


def test_targets_sniffer_parser_ignores_other_scripts_and_malformed_xml():
    from netra.core.fieldrun import parse_targets_sniffer_xml

    assert parse_targets_sniffer_xml(
        '<nmaprun><prescript><script id="other" output="192.168.0.8"/></prescript></nmaprun>',
        ["192.168.0.0/24"],
    ) == (set(), 0)
    assert parse_targets_sniffer_xml("<broken", ["192.168.0.0/24"]) == (set(), 0)


def test_nmap_xml_parser_retains_cpe_service_confidence_and_nse_output():
    from netra.core.fieldrun import parse_nmap_xml

    xml = """<nmaprun><host>
      <status state="up" reason="arp-response"/>
      <address addr="192.168.0.8" addrtype="ipv4"/>
      <hostnames><hostname name="workstation.local" type="PTR"/></hostnames>
      <os><osmatch name="Linux 6.x" accuracy="97"/></os>
      <ports><port protocol="tcp" portid="443">
        <state state="open" reason="syn-ack"/>
        <service name="https" product="Example HTTPS" version="1.2"
          method="probed" conf="10" tunnel="ssl">
          <cpe>cpe:/a:example:https:1.2</cpe>
        </service>
        <script id="ssl-cert" output="Subject: CN=workstation.local"/>
      </port></ports>
      <hostscript><script id="smb-os-discovery" output="OS: Example"/></hostscript>
    </host></nmaprun>"""
    record = parse_nmap_xml(xml)[0]
    assert record["status"] == "up"
    assert record["status_reason"] == "arp-response"
    assert record["hostname"] == "workstation.local"
    assert record["os_accuracy"] == "97"
    service = record["services"][0]
    assert service["cpe"] == ["cpe:/a:example:https:1.2"]
    assert service["conf"] == "10"
    assert service["reason"] == "syn-ack"
    assert service["scripts"][0]["id"] == "ssl-cert"
    assert record["host_scripts"][0]["id"] == "smb-os-discovery"


def test_merge_service_records_preserves_nse_script_evidence():
    from netra.core.fieldrun import merge_service_records

    merged = merge_service_records(
        [{"address": "192.168.0.8", "services": [
            {"protocol": "tcp", "port": 443, "state": "open", "scripts": []}
        ]}],
        [{"address": "192.168.0.8", "host_scripts": [
            {"id": "smb-os-discovery", "output": "OS: Example"}
        ], "services": [
            {"protocol": "tcp", "port": 443, "state": "open", "scripts": [
                {"id": "ssl-cert", "output": "CN=host.local"}
            ]}
        ]}],
    )
    assert merged[0]["services"][0]["scripts"][0]["id"] == "ssl-cert"
    assert merged[0]["host_scripts"][0]["id"] == "smb-os-discovery"


def test_nse_target_expansion_uses_newtargets_and_rechecks_scope(monkeypatch):
    from netra.core import fieldrun

    class FakeReport:
        def __init__(self):
            self.command = None
            self.messages = []

        def section(self, title):
            self.messages.append(title)

        def write(self, value=""):
            self.messages.append(value)

        def capture_command(self, label, command, timeout=300):
            self.command = command
            xml = """<nmaprun><prescript><script id="targets-sniffer"
              output="192.168.0.9&#10;172.16.10.5"/></prescript></nmaprun>"""
            return 0, xml, ""

    monkeypatch.setattr(fieldrun.shutil, "which", lambda name: "/usr/bin/nmap" if name == "nmap" else None)
    monkeypatch.setattr(fieldrun, "_privileged", lambda command: command)
    report = FakeReport()
    hosts = fieldrun.expand_targets_with_nse(
        report, ["192.168.0.0/24"], "wlan0", ["192.168.0.1"]
    )
    assert hosts == ["192.168.0.1", "192.168.0.9"]
    assert any(arg.startswith("--script-args=newtargets,") for arg in report.command)
    assert "-sL" in report.command
    assert "172.16.10.5" not in hosts
    assert any("отклонено: 1" in item for item in report.messages)
