import { createServer, IncomingMessage, ServerResponse } from "node:http";
import escapeHtml from "escape-html";

function saludo(req: IncomingMessage, res: ServerResponse): void {
  const url = new URL(req.url ?? "/", "http://localhost");
  const nombre = url.searchParams.get("nombre") ?? "mundo";
  res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
  // ruleid: basalto.javascript.xss-respuesta
  res.end(`<h1>Hola ${nombre}</h1>`);
}

function noEncontrado(req: IncomingMessage, res: ServerResponse): void {
  res.statusCode = 404;
  // ruleid: basalto.javascript.xss-respuesta
  res.write("<p>No existe " + req.url + "</p>");
  res.end();
}

function saludoSeguro(req: IncomingMessage, res: ServerResponse): void {
  const url = new URL(req.url ?? "/", "http://localhost");
  const nombre = url.searchParams.get("nombre") ?? "mundo";
  res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
  // ok: basalto.javascript.xss-respuesta
  res.end(`<h1>Hola ${escapeHtml(nombre)}</h1>`);
}

function saludoJson(req: IncomingMessage, res: ServerResponse): void {
  const url = new URL(req.url ?? "/", "http://localhost");
  res.writeHead(200, { "Content-Type": "application/json" });
  // ok: basalto.javascript.xss-respuesta
  res.end(JSON.stringify({ nombre: url.searchParams.get("nombre") }));
}

function salud(req: IncomingMessage, res: ServerResponse): void {
  res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
  // ok: basalto.javascript.xss-respuesta
  res.end(`<p>Node ${process.version}, ${req.method}</p>`);
}

function textoPlano(req: IncomingMessage, res: ServerResponse): void {
  res.setHeader("Content-Type", "text/plain; charset=utf-8");
  // ok: basalto.javascript.xss-respuesta
  res.end(`<p>${req.url}</p>`);
}

function eco(req: IncomingMessage, res: ServerResponse): void {
  res.writeHead(200, { "Content-Type": "text/plain" });
  // ok: basalto.javascript.xss-respuesta
  res.end(`<p>${req.url}</p>`);
}

createServer((req, res) => {
  if (req.url?.startsWith("/saludo-seguro")) return saludoSeguro(req, res);
  if (req.url?.startsWith("/saludo.json")) return saludoJson(req, res);
  if (req.url?.startsWith("/saludo")) return saludo(req, res);
  if (req.url === "/salud") return salud(req, res);
  if (req.url?.startsWith("/texto")) return textoPlano(req, res);
  if (req.url?.startsWith("/eco")) return eco(req, res);
  return noEncontrado(req, res);
}).listen(3000);
