import * as fs from "fs";
import * as http from "http";
import jwt, { JwtPayload } from "jsonwebtoken";

const CLAVE_PUBLICA = fs.readFileSync("/etc/jwt/publica.pem");
const CLAVE_PRIVADA = fs.readFileSync("/etc/jwt/privada.pem");

function tokenDe(req: http.IncomingMessage): string {
  return (req.headers.authorization ?? "").replace(/^Bearer /, "");
}

const servidor = http.createServer((req, res) => {
  try {
    // ruleid: basalto.javascript.jwt-sin-verificar
    const datos = jwt.verify(tokenDe(req), CLAVE_PUBLICA, { algorithms: ["RS256", "none"] }) as JwtPayload;
    res.end(JSON.stringify({ usuario: datos.sub }));
  } catch {
    res.writeHead(401).end();
  }
});

const servidorSeguro = http.createServer((req, res) => {
  try {
    // ok: basalto.javascript.jwt-sin-verificar
    const datos = jwt.verify(tokenDe(req), CLAVE_PUBLICA, { algorithms: ["RS256"] }) as JwtPayload;
    res.end(JSON.stringify({ usuario: datos.sub }));
  } catch {
    res.writeHead(401).end();
  }
});

function emitirSinFirma(sub: string): string {
  // ruleid: basalto.javascript.jwt-sin-verificar
  return jwt.sign({ sub }, "", { algorithm: "none", expiresIn: "1h" });
}

function emitir(sub: string): string {
  // ok: basalto.javascript.jwt-sin-verificar
  return jwt.sign({ sub }, CLAVE_PRIVADA, { algorithm: "RS256", expiresIn: "15m" });
}

export { emitir, emitirSinFirma, servidor, servidorSeguro };
