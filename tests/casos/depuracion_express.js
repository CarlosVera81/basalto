const express = require("express");
const errorhandler = require("errorhandler");

const app = express();
// ruleid: basalto.javascript.depuracion-activa
app.set("env", "development");
// ok: basalto.javascript.depuracion-activa
app.set("env", process.env.NODE_ENV || "production");

app.get("/", (req, res) => {
  res.send("ok");
});

// ruleid: basalto.javascript.depuracion-activa
app.use(errorhandler());

if (process.env.NODE_ENV === "development") {
  // ok: basalto.javascript.depuracion-activa
  app.use(errorhandler({ log: true }));
}

// ok: basalto.javascript.depuracion-activa
process.env.NODE_ENV !== "production" && app.use(errorhandler());

function iniciar(puerto) {
  // ruleid: basalto.javascript.depuracion-activa
  process.env.NODE_ENV = "development";
  app.listen(puerto);
}

module.exports = { app, iniciar };
