"""Optional FastAPI/Node contract replay. Requires the repository test extras."""

import json
import subprocess
from pathlib import Path

from fastapi.testclient import TestClient

from breakpoint_api.main import app

ROOT = Path(__file__).resolve().parents[2]


def main():
    exchanges = []
    with TestClient(app) as client:
        for action, name in (("attack", "main_case"), ("retest", "retest_case")):
            body = json.loads((ROOT / "examples" / f"{name}.json").read_text(encoding="utf-8"))
            response = client.post(f"/v1/{action}s", json=body)
            response.raise_for_status()
            exchanges.append({"action": action, "body": body, "response": response.json()})
    subprocess.run(
        ["node", "agentarts/scripts/check_frontend.mjs", "--native"],
        cwd=ROOT,
        input=json.dumps(exchanges),
        text=True,
        check=True,
    )


if __name__ == "__main__":
    main()
