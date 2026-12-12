import sqlite3

import pandas as pd
import sqlalchemy
from psycopg2 import sql

TABLA = "usuarios"


def buscar(con: sqlite3.Connection, nombre: str, orden: str):
    cur = con.cursor()
    # ruleid: basalto.python.sql-armado
    cur.execute(f"SELECT * FROM usuarios WHERE nombre = '{nombre}'")
    # ruleid: basalto.python.sql-armado
    cur.execute("SELECT * FROM usuarios WHERE nombre = '%s'" % nombre)
    consulta = "SELECT * FROM usuarios ORDER BY " + orden
    # ruleid: basalto.python.sql-armado
    cur.execute(consulta)
    # ruleid: basalto.python.sql-armado
    cur.execute("DELETE FROM t WHERE id = {}".format(nombre))
    # ruleid: basalto.python.sql-armado
    cur.execute("DELETE FROM t WHERE id = {id}".format(id=nombre))
    # ruleid: basalto.python.sql-armado
    sqlalchemy.text(f"SELECT {orden} FROM t")
    # ruleid: basalto.python.sql-armado
    cur.execute(f"SELECT * FROM {TABLA} WHERE nombre = '{nombre}'")
    # ruleid: basalto.python.sql-armado
    cur.executescript("UPDATE t SET a = 1 WHERE b = '" + nombre + "';")
    # ok: basalto.python.sql-armado
    cur.execute("SELECT * FROM usuarios WHERE nombre = ?", (nombre,))
    # ok: basalto.python.sql-armado
    cur.execute("SELECT * FROM usuarios")
    fijo = "SELECT 1"
    # ok: basalto.python.sql-armado
    cur.execute(fijo)
    # ok: basalto.python.sql-armado
    cur.execute(f"SELECT 1")
    # ok: basalto.python.sql-armado
    cur.execute(f"SELECT * FROM {TABLA} WHERE nombre = ?", (nombre,))
    # ok: basalto.python.sql-armado
    cur.executemany("INSERT INTO t (a) VALUES (?)", [(nombre,), (orden,)])


def por_ids(con: sqlite3.Connection, ids: list[int], limite: str):
    marcas = ",".join("?" * len(ids))
    # ok: basalto.python.sql-armado
    con.execute(f"SELECT * FROM t WHERE id IN ({marcas})", ids)
    # ok: basalto.python.sql-armado
    con.execute(f"SELECT * FROM t LIMIT {int(limite)}")
    n = int(limite)
    # ok: basalto.python.sql-armado
    con.execute("SELECT * FROM t LIMIT %d" % n)


def filtros(con: sqlite3.Connection, nombre: str | None, ciudad: str | None):
    condiciones, valores = [], []
    if nombre:
        condiciones.append("nombre = ?")
        valores.append(nombre)
    if ciudad:
        condiciones.append("ciudad = ?")
        valores.append(ciudad)
    consulta = "SELECT * FROM clientes"
    if condiciones:
        consulta += " WHERE " + " AND ".join(condiciones)
    # ok: basalto.python.sql-armado
    return con.execute(consulta, valores).fetchall()


def informe(motor, region: str, tabla: str):
    # ruleid: basalto.python.sql-armado
    df = pd.read_sql(f"SELECT * FROM ventas WHERE region = '{region}'", motor)
    # ok: basalto.python.sql-armado
    df2 = pd.read_sql("SELECT * FROM ventas WHERE region = %(r)s", motor, params={"r": region})
    with motor.connect() as c:
        # ok: basalto.python.sql-armado
        c.execute(sql.SQL("SELECT * FROM {}").format(sql.Identifier(tabla)))
    return df, df2
