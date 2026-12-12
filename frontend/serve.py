from pathlib import Path

from fastapi.staticfiles import StaticFiles

from breakpoint_api.main import app

app.mount("/", StaticFiles(directory=Path(__file__).with_name("dist"), html=True))
