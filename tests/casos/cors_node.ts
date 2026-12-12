import { createServer, IncomingMessage, ServerResponse } from "node:http";
import { Server } from "socket.io";

const PERMITIDOS = new Set(["https://app.ejemplo.com"]);

const servidor = createServer((req: IncomingMessage, res: ServerResponse) => {
  if (req.url === "/api/sesion") {
    // ruleid: basalto.javascript.cors-cabeceras
    res.setHeader("Access-Control-Allow-Origin", req.headers.origin ?? "*");
    res.setHeader("Access-Control-Allow-Credentials", "true");
    res.setHeader("Content-Type", "application/json");
    res.end(JSON.stringify({ usuario: "ana" }));
    return;
  }
  if (req.url === "/api/perfil") {
    res.setHeader("Access-Control-Allow-Credentials", "true");
    // ruleid: basalto.javascript.cors-cabeceras
    res.setHeader("Access-Control-Allow-Origin", req.headers["origin"]);
    res.end("{}");
    return;
  }
  const origen = req.headers.origin;
  if (origen && PERMITIDOS.has(origen)) {
    // ok: basalto.javascript.cors-cabeceras
    res.setHeader("Access-Control-Allow-Origin", origen);
    res.setHeader("Access-Control-Allow-Credentials", "true");
    res.setHeader("Vary", "Origin");
  }
  res.end("{}");
});

// socket.io acepta las mismas opciones del paquete cors.
const io = new Server(servidor, {
  // ruleid: basalto.javascript.cors-opciones
  cors: { origin: true, credentials: true },
});

const ioSeguro = new Server(servidor, {
  // ok: basalto.javascript.cors-opciones
  cors: { origin: [...PERMITIDOS], credentials: true },
});

io.on("connection", () => undefined);
ioSeguro.on("connection", () => undefined);
servidor.listen(3000);
