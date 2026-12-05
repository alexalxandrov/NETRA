import shutil
import socket
import struct
import subprocess

import pytest


def _write_one_packet(path):
    eth = bytes.fromhex("00112233445566778899aabb0800")
    payload = b"NETRA"
    udp = struct.pack("!HHHH", 12345, 53, 8 + len(payload), 0) + payload
    src = socket.inet_aton("192.0.2.1")
    dst = socket.inet_aton("198.51.100.2")
    total = 20 + len(udp)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 1, 0, 64, 17, 0, src, dst)
    frame = eth + ip + udp
    with path.open("wb") as stream:
        stream.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        stream.write(struct.pack("<IIII", 1767225600, 0, len(frame), len(frame)))
        stream.write(frame)


def test_tshark_can_write_pcapng_and_emit_fields_in_one_pass(tmp_path):
    tshark = shutil.which("tshark")
    if not tshark:
        pytest.skip("tshark is not installed")
    source = tmp_path / "sample.pcap"
    output = tmp_path / "copy.pcapng"
    _write_one_packet(source)
    result = subprocess.run(
        [tshark, "-n", "-r", str(source), "-w", str(output), "-P", "-T", "fields",
         "-E", "separator=/t", "-e", "frame.number", "-e", "ip.src", "-e", "ip.dst"],
        check=True, capture_output=True, text=True, timeout=20,
    )
    assert "192.0.2.1" in result.stdout
    assert "198.51.100.2" in result.stdout
    assert output.read_bytes().startswith(bytes.fromhex("0a0d0d0a"))


def test_capture_fields_used_by_netra_are_accepted(tmp_path):
    tshark = shutil.which("tshark")
    if not tshark:
        pytest.skip("tshark is not installed")
    source = tmp_path / "fields.pcap"
    _write_one_packet(source)
    result = subprocess.run(
        [
            tshark, "-n", "-r", str(source), "-T", "fields",
            "-E", "separator=/t", "-E", "quote=d",
            "-e", "frame.number", "-e", "_ws.col.info",
            "-e", "arp.src.proto_ipv4", "-e", "arp.src.hw_mac",
            "-e", "arp.dst.proto_ipv4", "-e", "arp.dst.hw_mac",
        ],
        capture_output=True, text=True, timeout=20,
    )
    assert result.returncode == 0, result.stderr
