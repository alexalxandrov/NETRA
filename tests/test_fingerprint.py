from netra.core.fingerprint import analyze_device_profile


def test_printer_classification_uses_service_and_device_identifier_evidence():
    profile = {
        "services": [
            {"port": 9100, "protocol": "tcp", "name": "jetdirect", "state": "open"},
            {"port": 631, "protocol": "tcp", "name": "ipp", "state": "open"},
        ],
        "hostnames": ["office-printer-01"],
        "hardware_facts": ["snmp_strings=HP LaserJet Enterprise"],
        "os": [],
        "roles": [],
    }

    result = analyze_device_profile(profile)

    assert result["type_guess"] == "Принтер/МФУ"
    classification = result["device_classifications"][0]
    assert classification["role"] == "printer"
    assert classification["evidence_source_count"] >= 2
    assert any("printer" in item.lower() for item in classification["evidence"])
    assert result["service_interpretations"][0]["knowledge_name"] == "JetDirect/RAW printing"
    assert "сетевая печать" in result["service_interpretations"][0]["knowledge_description"]


def test_camera_requires_more_than_a_generic_open_port_for_high_confidence():
    weak = analyze_device_profile({
        "services": [{"port": 554, "protocol": "tcp", "name": "rtsp", "state": "open"}],
        "hostnames": [], "hardware_facts": [], "os": [], "roles": [],
    })
    strong = analyze_device_profile({
        "services": [{"port": 554, "protocol": "tcp", "name": "rtsp", "state": "open"}],
        "hostnames": ["hall-camera-01"],
        "hardware_facts": ["snmp_strings=Hikvision IP Camera"],
        "os": [], "roles": [],
    })

    assert weak["device_classifications"][0]["role"] == "camera"
    assert weak["device_classifications"][0]["confidence"] == "низкая"
    assert strong["type_guess"] == "IP-камера/видеорегистратор"
    assert strong["device_classifications"][0]["evidence_source_count"] >= 2


def test_windows_host_uses_os_dhcp_and_service_evidence():
    result = analyze_device_profile({
        "services": [
            {"port": 445, "protocol": "tcp", "name": "microsoft-ds", "state": "open"},
            {"port": 3389, "protocol": "tcp", "name": "ms-wbt-server", "state": "open"},
        ],
        "hostnames": ["WIN-LAB-01"],
        "hardware_facts": ["dhcp_vendor_classes=MSFT 5.0"],
        "os": ["Microsoft Windows 11"],
        "roles": [],
    })

    assert result["type_guess"] == "Windows-узел"
    candidate = next(item for item in result["device_classifications"] if item["role"] == "windows")
    assert candidate["confidence"] == "высокая"
    assert candidate["evidence_source_count"] >= 3


def test_oui_vendor_alone_is_not_used_as_device_type_evidence():
    result = analyze_device_profile({
        "services": [],
        "hostnames": [],
        "hardware_facts": [],
        "os": [],
        "roles": [],
        "vendor": "Cisco Systems",
    })

    assert result["type_guess"] == "тип не установлен"
    assert result["device_classifications"] == []


def test_single_smb_service_is_not_mislabelled_as_a_nas():
    result = analyze_device_profile({
        "services": [{"port": 445, "protocol": "tcp", "name": "microsoft-ds", "state": "open"}],
        "hostnames": [], "hardware_facts": [], "os": [], "roles": [],
    })

    assert result["type_guess"] == "тип не установлен"
    assert all(item["role"] != "nas" for item in result["device_classifications"])


def test_service_interpretation_keeps_observation_separate_from_risk_context():
    result = analyze_device_profile({
        "services": [{"port": 23, "protocol": "tcp", "name": "telnet", "state": "open"}],
        "hostnames": [], "hardware_facts": [], "os": [], "roles": [],
    })
    service = result["service_interpretations"][0]

    assert service["knowledge_name"] == "Telnet"
    assert "без встроенного шифрования" in service["knowledge_description"]
    assert "не доказывает уязвимость" not in service["knowledge_context"]
    assert "Telnet" in service["knowledge_context"] or "административ" in service["knowledge_context"] or "необходимость" in service["knowledge_context"]


def test_non_open_ports_are_not_used_for_device_fingerprinting():
    result = analyze_device_profile({
        "services": [{"port": 9100, "protocol": "tcp", "name": "jetdirect", "state": "closed"}],
        "hostnames": [], "hardware_facts": [], "os": [], "roles": [],
    })

    assert result["type_guess"] == "тип не установлен"
    assert result["service_interpretations"] == []
