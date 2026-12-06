from netra.core.intelligence import (
    PacketAccumulator,
    findings_from_packet_summary,
)


def test_unclassified_payload_is_reported_with_flow_evidence_not_as_threat():
    accumulator = PacketAccumulator()
    accumulator.add({
        "src": "192.168.0.6", "dst": "185.177.207.18",
        "src_port": 54628, "dst_port": 30196,
        "protocol": "data", "protocol_stack": "eth:ip:tcp:data",
        "length": 410, "number": 1277, "info": "TCP payload",
    })
    accumulator.add({
        "src": "192.168.0.6", "dst": "185.177.207.18",
        "src_port": 54628, "dst_port": 30196,
        "protocol": "data", "protocol_stack": "eth:ip:tcp:data",
        "length": 346, "number": 1278, "info": "TCP payload",
    })
    summary = accumulator.summary()
    assert dict(summary["classes"])["unclassified_payload"] == 2
    assert dict(summary["class_bytes"])["unclassified_payload"] == 756
    assert summary["unclassified_flows"][0]["destination"] == "185.177.207.18"
    assert summary["unclassified_flows"][0]["destination_port"] == 30196
    findings = findings_from_packet_summary(summary)
    finding = next(item for item in findings if item["category"] == "traffic")
    assert finding["severity"] == "info"
    assert "не установлены" in finding["confidence"]
    assert "не считать generic data доказательством шифрования" in finding["recommendation"].lower()


def test_generic_data_on_https_port_is_not_assumed_to_be_tls():
    from netra.core.packet import classify_packet
    assert classify_packet({
        "protocol": "data",
        "protocol_stack": "eth:ip:tcp:data",
        "dst_port": 443,
    }) == "unclassified_payload"
