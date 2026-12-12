const http = require("node:http");
const { MongoClient, ObjectId } = require("mongodb");

const cliente = new MongoClient("mongodb://localhost:27017");
const usuarios = cliente.db("tienda").collection("usuarios");

http.createServer((req, res) => {
  let cuerpo = "";
  req.on("data", (trozo) => {
    cuerpo += trozo;
  });
  req.on("end", async () => {
    const datos = JSON.parse(cuerpo);
    // ruleid: basalto.javascript.nosql-filtro-de-peticion
    const usuario = await usuarios.findOne({ email: datos.email, clave: datos.clave });
    // ok: basalto.javascript.nosql-filtro-de-peticion
    const porId = await usuarios.findOne({ _id: new ObjectId(datos.id) });
    // ruleid: basalto.javascript.nosql-filtro-de-peticion
    await usuarios.deleteMany(datos.filtro);
    // ruleid: basalto.javascript.nosql-where
    const otros = await usuarios.find({ $where: "this.nombre == '" + String(datos.nombre) + "'" }).toArray();
    // ok: basalto.javascript.nosql-where
    const activos = await usuarios.find({ $where: `this.activo` }).toArray();
    res.end(JSON.stringify({ n: [usuario, porId, otros, activos].length }));
  });
}).listen(3000);
