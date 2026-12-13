import json

from fastapi import FastAPI, Request
from fastapi.responses import StreamingResponse

from agentarts.tests.test_cloud import SnapshotTests
from frontend.serve import app

service = FastAPI()
SnapshotTests.setUpClass()


@service.post("/workflow")
async def workflow(request: Request):
    data = await request.json()
    output = SnapshotTests().replay(data["inputs"]["query"])
    event = {
        "event": "workflow_finished",
        "data": {
            "status": {"desc": "succeeded"},
            "outputs": {"responseContent": json.dumps(output, ensure_ascii=False)},
        },
    }
    return StreamingResponse(
        iter(["data: " + json.dumps(event) + "\n\n"]), media_type="text/event-stream"
    )


service.mount("/", app)
