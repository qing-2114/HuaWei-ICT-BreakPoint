import pytest


@pytest.fixture(autouse=True)
def isolate_cloud_credentials(monkeypatch):
    for key in (
        "BREAKPOINT_CONSOLE_KEY",
        "AGENTARTS_RUNTIME_URL",
        "AGENTARTS_API_KEY",
        "AGENTARTS_IAM_TOKEN",
        "AGENTARTS_AUTH_TYPE",
        "AGENTARTS_WORKFLOW_VERSION",
        "BREAKPOINT_VERIFY_MCP_URL",
        "BREAKPOINT_VERIFY_MCP_KEY",
        "BREAKPOINT_MCP_API_KEY",
    ):
        monkeypatch.delenv(key, raising=False)
