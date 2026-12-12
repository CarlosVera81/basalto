const http = require("node:http");
const crypto = require("node:crypto");

const sesiones = new Map();

http
  .createServer((req, res) => {
    if (req.url === "/entrar" && req.method === "POST") {
      const id = crypto.randomUUID();
      sesiones.set(id, { creada: Date.now() });
      // ruleid: basalto.javascript.cookie-samesite-none
      res.setHeader("Set-Cookie", `sid=${id}; HttpOnly; Secure; SameSite=None; Path=/`);
      res.end("ok");
      return;
    }
    if (req.url === "/tema") {
      // ruleid: basalto.javascript.cookie-samesite-none
      res.setHeader("Set-Cookie", "tema=oscuro; Secure; SameSite=None");
      res.end("ok");
      return;
    }
    if (req.url === "/idioma") {
      // ok: basalto.javascript.cookie-samesite-none
      res.setHeader("Set-Cookie", "idioma=es; Secure; HttpOnly; SameSite=Lax");
      res.end("ok");
      return;
    }
    res.statusCode = 404;
    res.end();
  })
  .listen(3000);
