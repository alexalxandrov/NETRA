from netra.core.i18n import tr


def test_russian_and_english_navigation_labels():
    assert tr("capture", "ru") == "Захват трафика"
    assert tr("capture", "en") == "Live capture"


def test_unknown_language_falls_back_to_russian():
    assert tr("capture", "xx") == "Захват трафика"
