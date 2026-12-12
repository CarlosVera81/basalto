from fastapi import Depends, FastAPI, HTTPException
from sqlalchemy.orm import Session

from .db import obtener_sesion
from .modelos import Tarea

app = FastAPI()


@app.get("/tareas/{tarea_id}/completar")
def completar(tarea_id: int, db: Session = Depends(obtener_sesion)):
    tarea = db.get(Tarea, tarea_id)
    if tarea is None:
        raise HTTPException(status_code=404)
    tarea.completada = True
    # ruleid: basalto.python.get-cambia-estado
    db.commit()
    return {"ok": True}


@app.post("/tareas/{tarea_id}/completar")
def completar_post(tarea_id: int, db: Session = Depends(obtener_sesion)):
    tarea = db.get(Tarea, tarea_id)
    tarea.completada = True
    # ok: basalto.python.get-cambia-estado
    db.commit()
    return {"ok": True}


@app.get("/tareas/{tarea_id}")
def ver(tarea_id: int, db: Session = Depends(obtener_sesion)):
    # ok: basalto.python.get-cambia-estado
    tarea = db.get(Tarea, tarea_id)
    return {"titulo": tarea.titulo}
