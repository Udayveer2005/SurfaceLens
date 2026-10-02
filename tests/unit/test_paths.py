from surfacelens.utils.paths import extract_version, normalize_path


def test_normalize_path():
    assert normalize_path("/API/Users/?x=1") == "/api/users"
    assert normalize_path("/") == "/"


def test_extract_version():
    assert extract_version("/api/v1/users") == "v1"
    assert extract_version("/api/users") is None