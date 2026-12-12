const crypto = require("node:crypto");
const express = require("express");
const session = require("express-session");

const db = require("./db");
const Tarea = require("./modelos/tarea");

const app = express();
const router = express.Router();

app.use(
  session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    // ruleid: basalto.javascript.cookie-samesite-none
    cookie: { httpOnly: true, secure: true, sameSite: "none" },
  }),
);

app.get("/tareas/:id/borrar", async (req, res) => {
  // ruleid: basalto.javascript.get-cambia-estado
  await Tarea.findByIdAndDelete(req.params.id);
  res.redirect("/tareas");
});

app.get("/salir", function (req, res) {
  // ruleid: basalto.javascript.get-cambia-estado
  req.session.destroy(() => res.redirect("/"));
});

router.get("/posts/:id/me-gusta", async (req, res) => {
  // ruleid: basalto.javascript.get-cambia-estado
  await db.query("UPDATE posts SET me_gusta = me_gusta + 1 WHERE id = $1", [req.params.id]);
  res.redirect("/posts");
});

app.get("/tareas/:id/completar", async (req, res) => {
  const tarea = await Tarea.findById(req.params.id);
  tarea.completada = true;
  // ruleid: basalto.javascript.get-cambia-estado
  await tarea.save();
  res.redirect("/tareas");
});

app.get("/preferencias", (req, res) => {
  // ruleid: basalto.javascript.cookie-samesite-none
  res.cookie("tema", "oscuro", { secure: true, sameSite: 'None' });
  // ok: basalto.javascript.cookie-samesite-none
  res.cookie("idioma", "es", { secure: true, sameSite: "lax" });
  res.redirect("/");
});

app.post("/tareas/:id/borrar", async (req, res) => {
  // ok: basalto.javascript.get-cambia-estado
  await Tarea.findByIdAndDelete(req.params.id);
  res.redirect("/tareas");
});

app.get("/tareas", async (req, res) => {
  // ok: basalto.javascript.get-cambia-estado
  const tareas = await Tarea.find({ usuario: req.session.usuario });
  res.json(tareas);
});

app.get("/etag/:id", (req, res) => {
  // ok: basalto.javascript.get-cambia-estado
  const etag = crypto.createHash("sha256").update(req.params.id).digest("hex");
  const filtros = new URLSearchParams(req.query);
  // ok: basalto.javascript.get-cambia-estado
  filtros.delete("pagina");
  res.set("ETag", etag).json({ filtros: filtros.toString() });
});

app.use(router);
module.exports = app;
