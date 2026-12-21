import pytest

from vigilance_client import ClientError, agent_operation, origin


@pytest.mark.parametrize(
    "url",
    [
        "http://192.0.2.1",
        "https://user@example.com",
        "https://example.com/api",
        "https://example.com?query=x",
        "https://example.com#pane",
        "file://example.com",
    ],
)
def test_unsafe_core_origins(url):
    with pytest.raises(ClientError):
        origin(url)


def test_tls_and_loopback():
    assert origin("http://127.0.0.1:8000/") == "http://127.0.0.1:8000"
    assert origin("https://example.com:443") == "https://example.com:443"


@pytest.mark.parametrize(
    "operation", ["join", "approve", "review", "submit", "revoke", "request", "agents"]
)
def test_mcp_scope_is_closed(operation):
    with pytest.raises(ClientError):
        agent_operation(operation, {})


def test_case_path_is_bounded():
    with pytest.raises(ClientError):
        agent_operation("case", {"case_id": "../healthz"})
    with pytest.raises(ClientError):
        agent_operation("evidence", {"case_id": "a" * 32, "offset": 100001})
    _, route, _, query = agent_operation("evidence", {"case_id": "a" * 32, "offset": 20})
    assert route.endswith("/evidence")
    assert query == {"offset": 20}
