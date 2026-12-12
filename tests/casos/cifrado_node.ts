import { createServer, IncomingMessage, ServerResponse } from "node:http";
import CryptoJS from "crypto-js";
import TripleDES from "crypto-js/tripledes";
import MD5 from "crypto-js/md5";

const CLAVE: string = process.env.CLAVE_DATOS ?? "";

function cifrarCampo(texto: string): string {
  // ruleid: basalto.javascript.cifrado-debil
  return CryptoJS.DES.encrypt(texto, CLAVE).toString();
}

function descifrarCampo(dato: string): string {
  // ruleid: basalto.javascript.cifrado-debil
  return TripleDES.decrypt(dato, CLAVE).toString(CryptoJS.enc.Utf8);
}

function cifrarFlujo(texto: string): string {
  // ruleid: basalto.javascript.cifrado-debil
  return CryptoJS.RC4.encrypt(texto, CLAVE).toString();
}

function cifrarBloques(texto: string): string {
  return CryptoJS.AES.encrypt(texto, CryptoJS.enc.Hex.parse(CLAVE), {
    // ruleid: basalto.javascript.cifrado-debil
    mode: CryptoJS.mode.ECB,
    padding: CryptoJS.pad.Pkcs7,
  }).toString();
}

function cifrarAes(texto: string): string {
  const iv = CryptoJS.lib.WordArray.random(16);
  // ok: basalto.javascript.cifrado-debil
  const dato = CryptoJS.AES.encrypt(texto, CryptoJS.enc.Hex.parse(CLAVE), { iv, mode: CryptoJS.mode.CBC });
  return iv.toString() + ":" + dato.toString();
}

function huellaDeArchivo(contenido: string): string {
  // ruleid: basalto.javascript.hash-debil
  return CryptoJS.MD5(contenido).toString();
}

function huellaSuelta(contenido: string): string {
  // ruleid: basalto.javascript.hash-debil
  return MD5(contenido).toString();
}

function firma(contenido: string): string {
  // ruleid: basalto.javascript.hash-debil
  return CryptoJS.SHA1(contenido).toString(CryptoJS.enc.Hex);
}

function huellaSegura(contenido: string): string {
  // ok: basalto.javascript.hash-debil
  return CryptoJS.SHA256(contenido).toString();
}

function firmaHmac(contenido: string): string {
  // ok: basalto.javascript.hash-debil
  return CryptoJS.HmacSHA1(contenido, CLAVE).toString();
}

createServer((req: IncomingMessage, res: ServerResponse) => {
  let cuerpo = "";
  req.on("data", (trozo) => (cuerpo += trozo));
  req.on("end", () => {
    res.setHeader("Content-Type", "application/json");
    res.end(JSON.stringify({ dato: cifrarAes(cuerpo), huella: huellaSegura(cuerpo) }));
  });
}).listen(3000);
