import * as http from "http";
import * as https from "https";
import * as url from "url";

const PERMITIDOS = new Set(["api.ejemplo.com"]);

const servidor = http.createServer(async (req: http.IncomingMessage, res: http.ServerResponse) => {
  const direccion = new URL(req.url ?? "/", "http://localhost");

  if (direccion.pathname === "/proxy") {
    const destino = direccion.searchParams.get("url") ?? "";
    // ruleid: basalto.javascript.ssrf
    https.get(destino, (r) => r.pipe(res));
    return;
  }

  if (direccion.pathname === "/vista-previa") {
    // ruleid: basalto.javascript.ssrf
    const r = await fetch(direccion.searchParams.get("url") ?? "");
    res.statusCode = r.ok ? 200 : 502;
    res.end();
    return;
  }

  if (direccion.pathname === "/opciones") {
    const consulta = url.parse(req.url ?? "", true).query;
    // ruleid: basalto.javascript.ssrf
    http.request({ hostname: String(consulta.host), path: "/estado" }, (r) => r.pipe(res)).end();
    return;
  }

  if (direccion.pathname === "/seguro/lista-permitida") {
    const destino = direccion.searchParams.get("url") ?? "";
    const partes = new URL(destino);
    if (!PERMITIDOS.has(partes.hostname)) {
      res.statusCode = 400;
      res.end();
      return;
    }
    // ok: basalto.javascript.ssrf
    https.get(destino, (r) => r.pipe(res));
    return;
  }

  const id = direccion.searchParams.get("id") ?? "";
  // ok: basalto.javascript.ssrf
  const r = await fetch(`https://api.ejemplo.com/items/${encodeURIComponent(id)}`);
  res.statusCode = r.ok ? 200 : 502;
  res.end();
});

servidor.listen(8080);
