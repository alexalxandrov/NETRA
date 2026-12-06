from netra.core.metasploit import plan_safe_auxiliaries, plan_safe_vulnerability_checks, build_resource_script


def test_safe_auxiliary_plan_matches_multiple_service_families():
    records = [{
        "address": "192.0.2.20",
        "services": [
            {"port": 80, "protocol": "tcp", "name": "http", "state": "open"},
            {"port": 22, "protocol": "tcp", "name": "ssh", "state": "open"},
            {"port": 445, "protocol": "tcp", "name": "microsoft-ds", "state": "open"},
            {"port": 3306, "protocol": "tcp", "name": "mysql", "state": "open"},
        ],
    }]
    tasks = plan_safe_auxiliaries(records)
    modules = {item[0] for item in tasks}
    assert "auxiliary/scanner/http/http_version" in modules
    assert "auxiliary/scanner/ssh/ssh_version" in modules
    assert "auxiliary/scanner/smb/smb_version" in modules
    assert "auxiliary/scanner/mysql/mysql_version" in modules
    assert all(module.startswith("auxiliary/scanner/") for module, _, _ in tasks)
    assert "auxiliary/scanner/smb/smb_ms17_010" in {
        item[0] for item in plan_safe_vulnerability_checks(records)
    }


def test_resource_script_rejects_non_scanner_modules():
    try:
        build_resource_script([("exploit/linux/http/example", "192.0.2.20", 80)])
    except ValueError:
        pass
    else:
        raise AssertionError("exploit module must be rejected")
