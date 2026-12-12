const fsp = require("node:fs/promises");
const http = require("node:http");

const ejs = require("ejs");
const nunjucks = require("nunjucks");

http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://localhost");
  const nombre = url.searchParams.get("nombre") || "";
  // ruleid: basalto.javascript.plantilla-de-texto
  const html = nunjucks.renderString(`<p>Hola ${nombre}</p>`, {});
  // ok: basalto.javascript.plantilla-de-texto
  const html2 = nunjucks.renderString("<p>Hola {{ nombre }}</p>", { nombre });
  const fuente = await fsp.readFile("vistas/hola.ejs", "utf8");
  // ok: basalto.javascript.plantilla-de-texto
  const html3 = ejs.render(fuente, { nombre });
  // ruleid: basalto.javascript.plantilla-de-texto
  const html4 = ejs.compile(nombre)({});
  res.end(String(html.length + html2.length + html3.length + html4.length));
}).listen(3000);
