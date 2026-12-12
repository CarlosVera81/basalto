import * as fs from "fs";
import * as http from "http";
import * as https from "https";
import * as tls from "tls";

const CA_INTERNO = fs.readFileSync("/etc/ssl/ca-interno.pem");

if (process.env.NODE_ENV !== "production") {
  // ruleid: basalto.javascript.tls-sin-verificar-en-proceso
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
}

function desactivarGlobal(): void {
  // ruleid: basalto.javascript.tls-sin-verificar-en-proceso
  process.env["NODE_TLS_REJECT_UNAUTHORIZED"] = "0";
}

function activarGlobal(): void {
  // ok: basalto.javascript.tls-sin-verificar-en-proceso
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "1";
}

function conectarCola(): tls.TLSSocket {
  // ruleid: basalto.javascript.tls-sin-verificar
  return tls.connect({ host: "cola.ejemplo.com", port: 5671, rejectUnauthorized: false });
}

function conectarColaSegura(): tls.TLSSocket {
  // ok: basalto.javascript.tls-sin-verificar
  return tls.connect({ host: "cola.ejemplo.com", port: 5671, ca: CA_INTERNO });
}

const servidor = http.createServer((req, res) => {
  const salida = https.request(
    // ruleid: basalto.javascript.tls-sin-verificar
    { hostname: "api.ejemplo.com", path: "/v1/salud", method: "GET", rejectUnauthorized: false },
    (r) => {
      res.writeHead(r.statusCode ?? 502);
      res.end();
    },
  );
  salida.end();
});

const servidorSeguro = http.createServer((req, res) => {
  const salida = https.request(
    // ok: basalto.javascript.tls-sin-verificar
    { hostname: "api.ejemplo.com", path: "/v1/salud", method: "GET", ca: CA_INTERNO },
    (r) => {
      res.writeHead(r.statusCode ?? 502);
      res.end();
    },
  );
  salida.end();
});

export { activarGlobal, conectarCola, conectarColaSegura, desactivarGlobal, servidor, servidorSeguro };
