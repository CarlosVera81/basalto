import os

import uvicorn
from fastapi import FastAPI
from starlette.applications import Starlette

# ruleid: basalto.python.depuracion-activa
app = FastAPI(title="Tareas", debug=True)
# ok: basalto.python.depuracion-activa
admin = FastAPI(title="Administración", debug=os.environ.get("APP_DEBUG") == "1")
# ruleid: basalto.python.depuracion-activa
interno = Starlette(debug=True, routes=[])


@app.get("/")
async def inicio():
    return {"ok": True}


if __name__ == "__main__":
    # ok: basalto.python.depuracion-activa
    uvicorn.run("principal:app", host="127.0.0.1", port=8000, log_level="debug")
