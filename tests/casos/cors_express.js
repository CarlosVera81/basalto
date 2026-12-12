const express = require("express");
const cors = require("cors");

const app = express();
const ORIGENES = ["https://app.ejemplo.com", "https://panel.ejemplo.com"];

// origin: true refleja el Origin recibido.
// ruleid: basalto.javascript.cors-opciones
app.use(cors({ origin: true, credentials: true }));

// Sin origin, el paquete cors usa "*".
// ruleid: basalto.javascript.cors-opciones
app.use("/api", cors({ credentials: true, methods: ["GET", "POST"] }));

// ruleid: basalto.javascript.cors-opciones
const opcionesCors = {
  origin: (origen, callback) => callback(null, true),
  credentials: true,
};
app.use("/cuentas", cors(opcionesCors));

// ruleid: basalto.javascript.cors-opciones
const opcionesSocios = {
  credentials: true,
  origin: function (origen, callback) {
    callback(null, true);
  },
};
app.use("/socios", cors(opcionesSocios));

// ruleid: basalto.javascript.cors-opciones
app.use("/regex", cors({ origin: /.*/, credentials: true }));

// ok: basalto.javascript.cors-opciones
app.use("/seguro", cors({ origin: ORIGENES, credentials: true }));

// ok: basalto.javascript.cors-opciones
const opcionesListas = {
  origin: (origen, callback) => callback(null, ORIGENES.includes(origen)),
  credentials: true,
};
app.use("/listas", cors(opcionesListas));

// Comodín sin credenciales: una API pública.
// ok: basalto.javascript.cors-opciones
app.use("/publica", cors({ origin: "*" }));

// ok: basalto.javascript.cors-opciones
app.use("/abierta", cors());

app.use("/manual", (req, res, next) => {
  // ruleid: basalto.javascript.cors-cabeceras
  res.header("Access-Control-Allow-Origin", req.headers.origin);
  res.header("Access-Control-Allow-Credentials", "true");
  next();
});

app.get("/perfil", (req, res) => {
  res.set("Access-Control-Allow-Credentials", true);
  // ruleid: basalto.javascript.cors-cabeceras
  res.set("Access-Control-Allow-Origin", req.get("Origin"));
  res.json({ nombre: "Ana" });
});

app.get("/estado", (req, res) => {
  // Comodín sin credenciales.
  // ok: basalto.javascript.cors-cabeceras
  res.set("Access-Control-Allow-Origin", "*");
  res.json({ estado: "ok" });
});

app.get("/cuenta", (req, res) => {
  const origen = req.get("Origin");
  if (ORIGENES.includes(origen)) {
    // ok: basalto.javascript.cors-cabeceras
    res.set("Access-Control-Allow-Origin", origen);
    res.set("Access-Control-Allow-Credentials", "true");
    res.set("Vary", "Origin");
  }
  res.json({ saldo: 0 });
});

app.get("/fijo", (req, res) => {
  // ok: basalto.javascript.cors-cabeceras
  res.set("Access-Control-Allow-Origin", "https://app.ejemplo.com");
  res.set("Access-Control-Allow-Credentials", "true");
  res.json({ ok: true });
});

app.listen(3000);
