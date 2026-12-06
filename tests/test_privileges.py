from netra.core.privileges import SudoLease


def test_sudo_lease_authenticates_once_and_starts_keepalive(monkeypatch):
    import subprocess

    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0, stdout="")

    monkeypatch.setattr("netra.core.privileges.shutil.which", lambda name: "/usr/bin/sudo")
    monkeypatch.setattr("netra.core.privileges.subprocess.run", fake_run)
    lease = SudoLease(refresh_interval=1000)
    ok, message = lease.start()
    try:
        assert ok is True
        assert message == ""
        assert calls[0][0] == ["/usr/bin/sudo", "-v"]
        assert lease.authenticated is True
    finally:
        assert lease.close() == ""


def test_sudo_lease_reports_authentication_failure(monkeypatch):
    import subprocess

    def fake_run(command, **kwargs):
        return subprocess.CompletedProcess(command, 1, stdout="not allowed")

    monkeypatch.setattr("netra.core.privileges.shutil.which", lambda name: "/usr/bin/sudo")
    monkeypatch.setattr("netra.core.privileges.subprocess.run", fake_run)
    lease = SudoLease()
    ok, message = lease.start()
    assert ok is False
    assert "not allowed" in message
    assert lease.authenticated is False


def test_sudo_lease_reports_missing_sudo(monkeypatch):
    monkeypatch.setattr("netra.core.privileges.shutil.which", lambda name: None)
    ok, message = SudoLease().start()
    assert ok is False
    assert "sudo" in message.lower()
