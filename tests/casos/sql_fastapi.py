import aiosqlite
import asyncpg
from fastapi import Depends, FastAPI
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

app = FastAPI()
motor = create_engine("sqlite:///app.db")


def sesion():
    with Session(motor) as s:
        yield s


@app.get("/productos")
def productos(categoria: str, limite: int = 10, s: Session = Depends(sesion)):
    # ruleid: basalto.python.sql-armado
    filas = s.execute(text(f"SELECT * FROM productos WHERE categoria = '{categoria}'")).all()
    # ok: basalto.python.sql-armado
    filas = s.execute(text("SELECT * FROM productos WHERE categoria = :c"), {"c": categoria}).all()
    # ok: basalto.python.sql-armado
    filas = s.execute(text(f"SELECT * FROM productos LIMIT {int(limite)}")).all()
    return [dict(f._mapping) for f in filas]


@app.get("/clientes")
async def clientes(nombre: str):
    async with aiosqlite.connect("app.db") as db:
        # ruleid: basalto.python.sql-armado
        cur = await db.execute("SELECT * FROM clientes WHERE nombre = '%s'" % nombre)
        # ok: basalto.python.sql-armado
        cur = await db.execute("SELECT * FROM clientes WHERE nombre = ?", (nombre,))
        return await cur.fetchall()


@app.get("/ventas")
async def ventas(region: str):
    conn = await asyncpg.connect("postgresql://localhost/ventas")
    # ruleid: basalto.python.sql-armado
    filas = await conn.fetch("SELECT * FROM ventas WHERE region = '{}'".format(region))
    # ok: basalto.python.sql-armado
    filas = await conn.fetch("SELECT * FROM ventas WHERE region = $1", region)
    # ruleid: basalto.python.sql-armado
    total = await conn.fetchval(f"SELECT count(*) FROM ventas WHERE region = '{region}'")
    # ok: basalto.python.sql-armado
    total = await conn.fetchval("SELECT count(*) FROM ventas WHERE region = $1", region)
    return {"filas": [dict(f) for f in filas], "total": total}


@app.get("/stock")
async def stock(bodega: str):
    pool = await asyncpg.create_pool("postgresql://localhost/stock")
    async with pool.acquire() as conexion:
        # ruleid: basalto.python.sql-armado
        filas = await conexion.fetch("SELECT * FROM stock WHERE bodega = '" + bodega + "'")
        # ok: basalto.python.sql-armado
        filas = await conexion.fetch("SELECT * FROM stock WHERE bodega = $1", bodega)
    return [dict(f) for f in filas]
