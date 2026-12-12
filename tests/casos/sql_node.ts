import http from "node:http";

import { PrismaClient } from "@prisma/client";
import Database from "better-sqlite3";
import mysql from "mysql2/promise";

const db = new Database("app.db");
const prisma = new PrismaClient();
const patron = /^[a-z]+$/;

const servidor = http.createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", "http://localhost");
  const nombre = url.searchParams.get("nombre") ?? "";
  // ruleid: basalto.javascript.sql-armado
  const fila = db.prepare(`SELECT * FROM usuarios WHERE nombre = '${nombre}'`).get();
  // ok: basalto.javascript.sql-armado
  const fila2 = db.prepare("SELECT * FROM usuarios WHERE nombre = ?").get(nombre);
  // ruleid: basalto.javascript.sql-armado
  db.exec("DELETE FROM sesiones WHERE usuario = '" + nombre + "'");
  // ok: basalto.javascript.sql-armado
  const valido = patron.exec(`${nombre}`);
  const conexion = await mysql.createConnection({ host: "localhost", database: "tienda" });
  // ruleid: basalto.javascript.sql-armado
  const [filas] = await conexion.execute(`SELECT * FROM pedidos WHERE cliente = '${nombre}'`);
  // ok: basalto.javascript.sql-armado
  const [filas2] = await conexion.execute("SELECT * FROM pedidos WHERE cliente = ?", [nombre]);
  // ruleid: basalto.javascript.sql-armado
  const u1 = await prisma.$queryRawUnsafe(`SELECT * FROM "User" WHERE name = '${nombre}'`);
  // ok: basalto.javascript.sql-armado
  const u2 = await prisma.$queryRaw`SELECT * FROM "User" WHERE name = ${nombre}`;
  // ok: basalto.javascript.sql-armado
  const u3 = await prisma.$queryRawUnsafe("SELECT * FROM \"User\" WHERE name = $1", nombre);
  res.end(JSON.stringify({ n: [fila, fila2, valido, filas, filas2, u1, u2, u3].length }));
});

servidor.listen(3000);
