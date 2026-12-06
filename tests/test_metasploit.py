from netra.core.metasploit import plan_safe_auxiliaries, plan_safe_vulnerability_checks, build_resource_script


def test_safe_auxiliary_plan_matches_multiple_service_families():
    records = [{
        "address": "192.0.2.20",
        "services": [
            {"port": 80, "protocol": "tcp", "name": "http", "state": "open"},
            {"port": 22, "protocol": "tcp", "name": "ssh", "state": "open"},
            {"port": 445, "protocol": "tcp", "name": "microsoft-ds", "state": "open"},
            {"port": 3306, "protocol": "tcp", "name": "mysql", "state": "open"},
            {"port": 1433, "protocol": "tcp", "name": "ms-sql-s", "state": "open"},
            {"port": 161, "protocol": "tcp", "name": "snmp", "state": "open"},
            {"port": 5900, "protocol": "tcp", "name": "vnc", "state": "open"},
            {"port": 6379, "protocol": "tcp", "name": "redis", "state": "open"},
            {"port": 389, "protocol": "tcp", "name": "ldap", "state": "open"},
            {"port": 2049, "protocol": "tcp", "name": "nfs", "state": "open"},
        ],
    }]
    tasks = plan_safe_auxiliaries(records)
    modules = {item[0] for item in tasks}
    assert "auxiliary/scanner/http/http_version" in modules
    assert "auxiliary/scanner/ssh/ssh_version" in modules
    assert "auxiliary/scanner/smb/smb_version" in modules
    assert "auxiliary/scanner/mysql/mysql_version" in modules
    assert "auxiliary/scanner/mssql/mssql_ping" in modules
    assert "auxiliary/scanner/snmp/snmp_enum" in modules
    assert "auxiliary/scanner/vnc/vnc_none_auth" in modules
    assert "auxiliary/scanner/redis/redis_server" in modules
    assert "auxiliary/scanner/ldap/ldap_server_info" in modules
    assert "auxiliary/scanner/nfs/nfsmount" in modules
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
