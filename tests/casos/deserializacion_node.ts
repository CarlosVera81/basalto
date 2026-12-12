import * as http from "node:http";

import * as funcster from "funcster";
import { unserialize } from "node-serialize";
import { deserialize } from "serialize-to-js";

http.createServer((req, res) => {
  let cuerpo = "";
  req.on("data", (trozo: Buffer) => {
    cuerpo += trozo.toString();
  });
  req.on("end", () => {
    // ruleid: basalto.javascript.deserializacion-insegura
    const a = funcster.deepDeserialize(JSON.parse(cuerpo));
    // ruleid: basalto.javascript.deserializacion-insegura
    const b = deserialize(cuerpo);
    // ruleid: basalto.javascript.deserializacion-insegura
    const c = unserialize(cuerpo);
    // ok: basalto.javascript.deserializacion-insegura
    const d = JSON.parse(cuerpo);
    // ok: basalto.javascript.deserializacion-insegura
    const e = deserialize("{a: 1}");
    res.end(String([a, b, c, d, e].length));
  });
}).listen(3000);
