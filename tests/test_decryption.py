import pytest

from netra.core.decryption import (
    TsharkDecryptionProfile,
    redact_tshark_command,
    tshark_decryption_options,
    wifi_wpa_options,
)


def test_wpa_options_enable_decryption_and_uri_escape_delimiters():
    options = wifi_wpa_options("Lab: Network", "strong:key%phrase")
    assert options[:2] == ["-o", "wlan.enable_decryption:TRUE"]
    assert "%3A" in options[3]
    assert "%25" in options[3]
    assert ":Lab%3A%20Network" in options[3]


@pytest.mark.parametrize(
    "ssid,passphrase",
    [("", "12345678"), ("x" * 33, "12345678"), ("ssid", "short"), ("ssid", "x" * 64)],
)
def test_wpa_options_reject_invalid_credentials(ssid, passphrase):
    with pytest.raises(ValueError):
        wifi_wpa_options(ssid, passphrase)


def test_tshark_decryption_options_accept_keylog_and_wifi_credentials(tmp_path):
    keylog = tmp_path / "tls.keys"
    keylog.write_text("CLIENT_RANDOM fake\n")
    options = tshark_decryption_options(keylog, ("Lab", "strong-passphrase"))
    assert "tls.keylog_file:" + str(keylog) in options
    assert options[-2:] == ["-C", "NETRA"]


def test_command_log_redacts_wifi_key_and_tls_keylog_path(tmp_path):
    keylog = tmp_path / "private.keys"
    command = [
        "tshark", "-o", "tls.keylog_file:" + str(keylog),
        "-o", 'uat:80211_keys:"wpa-pwd","secret:Lab"',
    ]
    safe = redact_tshark_command(command)
    assert "secret" not in " ".join(safe)
    assert str(keylog) not in " ".join(safe)
    assert "[REDACTED-WIFI-KEY]" in safe
    assert "tls.keylog_file:[provided]" in safe


def test_wifi_profile_keeps_credentials_in_private_files_not_command_args():
    profile = TsharkDecryptionProfile(("Lab", "strong-passphrase")).start()
    try:
        assert profile.arguments == ["-C", "NETRA"]
        config = (
            __import__("pathlib").Path(profile.env["XDG_CONFIG_HOME"])
            / "wireshark" / "profiles" / "NETRA"
        )
        key_file = config / "80211_keys"
        assert key_file.is_file()
        import hashlib
        expected_psk = hashlib.pbkdf2_hmac(
            "sha1", b"strong-passphrase", b"Lab", 4096, 32
        ).hex()
        assert key_file.read_text().strip() == '"wpa-psk","' + expected_psk + '"'
        assert key_file.stat().st_mode & 0o777 == 0o600
        assert (config / "preferences").read_text().strip() == "wlan.enable_decryption: TRUE"
    finally:
        root = profile.env["XDG_CONFIG_HOME"]
        profile.close()
        assert not __import__("pathlib").Path(root).exists()
