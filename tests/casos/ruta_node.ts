import * as fs from "fs";
import * as http from "http";
import * as path from "path";
import * as url from "url";

const BASE = "/srv/publico";

const servidor = http.createServer((req: http.IncomingMessage, res: http.ServerResponse) => {
  const direccion = new URL(req.url ?? "/", "http://localhost");

  if (direccion.pathname === "/leer") {
    const nombre = direccion.searchParams.get("archivo") ?? "";
    // ruleid: basalto.javascript.ruta-de-la-peticion
    fs.readFile(path.join(BASE, nombre), (err) => {
      res.statusCode = err ? 404 : 200;
      res.end();
    });
    return;
  }

  if (direccion.pathname === "/flujo") {
    const consulta = url.parse(req.url ?? "", true).query;
    // ruleid: basalto.javascript.ruta-de-la-peticion
    fs.createReadStream(path.join(BASE, String(consulta.ruta))).pipe(res);
    return;
  }

  if (direccion.pathname.startsWith("/estatico/")) {
    // ruleid: basalto.javascript.ruta-de-la-peticion
    fs.createReadStream(path.join(BASE, decodeURIComponent(req.url ?? ""))).pipe(res);
    return;
  }

  if (direccion.pathname === "/seguro/basename") {
    const nombre = path.basename(direccion.searchParams.get("archivo") ?? "");
    // ok: basalto.javascript.ruta-de-la-peticion
    fs.createReadStream(path.join(BASE, nombre)).pipe(res);
    return;
  }

  if (direccion.pathname === "/seguro/prefijo") {
    const ruta = path.resolve(BASE, direccion.searchParams.get("archivo") ?? "");
    if (!ruta.startsWith(BASE + path.sep)) {
      res.statusCode = 404;
      res.end();
      return;
    }
    // ok: basalto.javascript.ruta-de-la-peticion
    fs.createReadStream(ruta).pipe(res);
    return;
  }

  // ok: basalto.javascript.ruta-de-la-peticion
  fs.createReadStream(path.join(BASE, "indice.html")).pipe(res);
});

servidor.listen(8080);
