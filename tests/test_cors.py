import pytest

from secura.cors import parse_cors_origins


def test_parse_cors_origins_normalizes_and_deduplicates_exact_origins():
    assert parse_cors_origins(
        " https://Secura-Demo.vercel.app/, https://secura-demo.vercel.app, http://localhost:80, http://localhost:5173 "
    ) == ["https://secura-demo.vercel.app", "http://localhost", "http://localhost:5173"]


@pytest.mark.parametrize(
    "value",
    [
        "*",
        "https://example.com/path",
        "https://user:password@example.com",
        "file:///tmp/site",
        "https://example.com?query=1",
        "https://example.com#section",
        "https://example.com:invalid",
    ],
)
def test_parse_cors_origins_rejects_non_origins(value):
    with pytest.raises(ValueError):
        parse_cors_origins(value)
