const express = require("express");
const mysql = require("mysql2");
const { Pool } = require("pg");
const sqlite3 = require("sqlite3");
const knex = require("knex")({ client: "pg" });
const { Sequelize, QueryTypes } = require("sequelize");
const SQL = require("sql-template-strings");
const axios = require("axios");

const app = express();
app.use(express.json());
const conexion = mysql.createConnection({ host: "localhost", database: "tienda" });
const pool = new Pool();
const db = new sqlite3.Database("app.db");
const sequelize = new Sequelize("sqlite::memory:");
const cache = new Map();
const API = "https://api.example.com";

app.get("/usuarios", (req, res) => {
  // ruleid: basalto.javascript.sql-armado
  conexion.query("SELECT * FROM usuarios WHERE nombre = '" + req.query.nombre + "'", (err, filas) => {
    // ok: basalto.javascript.sql-armado
    conexion.query("SELECT * FROM usuarios WHERE nombre = ?", [req.query.nombre], () => {});
    res.json({ total: filas.length });
  });
});

app.get("/pedidos/:id", async (req, res) => {
  // ruleid: basalto.javascript.sql-armado
  const r1 = await pool.query(`SELECT * FROM pedidos WHERE id = ${req.params.id}`);
  // ok: basalto.javascript.sql-armado
  const r2 = await pool.query("SELECT * FROM pedidos WHERE id = $1", [req.params.id]);
  // ok: basalto.javascript.sql-armado
  const r3 = await pool.query(SQL`SELECT * FROM pedidos WHERE id = ${req.params.id}`);
  // ok: basalto.javascript.sql-armado
  const r4 = await pool.query(`SELECT * FROM pedidos ORDER BY fecha`);
  res.json({ n: r1.rowCount + r2.rowCount + r3.rowCount + r4.rowCount });
});

app.get("/productos", (req, res) => {
  const categoria = req.query.categoria;
  // ruleid: basalto.javascript.sql-armado
  db.all(`SELECT * FROM productos WHERE categoria = '${categoria}'`, (err, filas) => {
    // ok: basalto.javascript.sql-armado
    db.get("SELECT count(*) AS n FROM productos WHERE categoria = ?", [categoria], () => {});
    // ok: basalto.javascript.sql-armado
    const previo = cache.get(`${categoria}:${req.query.pagina}`);
    res.json({ total: filas.length, previo: Boolean(previo) });
  });
});

app.post("/buscar", async (req, res) => {
  // ruleid: basalto.javascript.sql-armado
  const a = await sequelize.query(`SELECT * FROM clientes WHERE ciudad = '${req.body.ciudad}'`, { type: QueryTypes.SELECT });
  // ok: basalto.javascript.sql-armado
  const b = await sequelize.query("SELECT * FROM clientes WHERE ciudad = :ciudad", { replacements: { ciudad: req.body.ciudad }, type: QueryTypes.SELECT });
  // ruleid: basalto.javascript.sql-armado
  const c = await knex.raw(`SELECT * FROM clientes WHERE nombre = '${req.body.nombre}'`);
  // ok: basalto.javascript.sql-armado
  const d = await knex.raw("SELECT * FROM clientes WHERE nombre = ?", [req.body.nombre]);
  // ruleid: basalto.javascript.sql-armado
  const e = await knex("clientes").whereRaw("nombre = '" + req.body.nombre + "'");
  // ok: basalto.javascript.sql-armado
  const f = await knex("clientes").whereRaw("nombre = ?", [req.body.nombre]);
  // ok: basalto.javascript.sql-armado
  const remoto = await axios.get(`${API}/clientes/${req.body.nombre}`);
  res.json({ n: a.length + b.length + c.rows.length + d.rows.length + e.length + f.length, remoto: remoto.status });
});

app.post("/varios", async (req, res) => {
  const ids = req.body.ids;
  const marcas = ids.map(() => "?").join(", ");
  // ok: basalto.javascript.sql-armado
  conexion.query(`SELECT * FROM productos WHERE id IN (${marcas})`, ids, () => {});
  // ok: basalto.javascript.sql-armado
  await pool.query(`SELECT * FROM productos WHERE id IN (${ids.map((_, i) => `$${i + 1}`).join(", ")})`, ids);
  // ok: basalto.javascript.sql-armado
  conexion.query("SELECT * FROM productos WHERE nombre = " + conexion.escape(req.body.nombre), () => {});
  const limite = parseInt(req.body.limite, 10);
  // ok: basalto.javascript.sql-armado
  conexion.query(`SELECT * FROM productos LIMIT ${limite}`, () => {});
  res.json({ ok: true });
});

app.listen(3000);
