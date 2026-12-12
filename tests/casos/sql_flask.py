import sqlite3

from flask import Flask, g, request
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import text

app = Flask(__name__)
db = SQLAlchemy(app)


def conexion() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect("app.db")
    return g.db


@app.route("/usuarios")
def usuarios():
    nombre = request.args.get("nombre", "")
    cur = conexion().cursor()
    # ruleid: basalto.python.sql-armado
    cur.execute(f"SELECT * FROM usuarios WHERE nombre = '{nombre}'")
    # ok: basalto.python.sql-armado
    cur.execute("SELECT * FROM usuarios WHERE nombre = ?", (nombre,))
    return {"usuarios": cur.fetchall()}


@app.route("/pedidos")
def pedidos():
    orden = request.args.get("orden", "fecha")
    # ruleid: basalto.python.sql-armado
    filas = db.session.execute(text("SELECT * FROM pedidos ORDER BY " + orden)).all()
    # ok: basalto.python.sql-armado
    filas = db.session.execute(text("SELECT * FROM pedidos WHERE id = :id"), {"id": orden}).all()
    return {"pedidos": [dict(f._mapping) for f in filas]}


@app.post("/borrar")
def borrar():
    codigo = request.form["codigo"]
    with db.engine.connect() as c:
        # ruleid: basalto.python.sql-armado
        c.exec_driver_sql("DELETE FROM cupones WHERE codigo = '%s'" % codigo)
        # ok: basalto.python.sql-armado
        c.exec_driver_sql("DELETE FROM cupones WHERE codigo = ?", (codigo,))
    return {"ok": True}
