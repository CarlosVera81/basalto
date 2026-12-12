const express = require("express");
const Stripe = require("stripe");
const { Producto } = require("./modelos");

const app = express();
app.use(express.json());
const stripe = Stripe(process.env.STRIPE_SECRET_KEY);
const PRECIOS = { basico: 990, pro: 2990 };
const MINIMO = 100;
const MAXIMO = 1000000;

app.post("/pagar", async (req, res) => {
  const intento = await stripe.paymentIntents.create({
    // ruleid: basalto.javascript.monto-de-la-peticion
    amount: req.body.amount,
    currency: "usd",
  });
  res.json({ secreto: intento.client_secret });
});

app.post("/pagar-corto", async (req, res) => {
  const { amount } = req.body;
  // ruleid: basalto.javascript.monto-de-la-peticion
  const intento = await stripe.paymentIntents.create({ amount, currency: "usd" });
  res.json({ secreto: intento.client_secret });
});

app.post("/checkout", async (req, res) => {
  const sesion = await stripe.checkout.sessions.create({
    line_items: [{
      price_data: {
        currency: "usd",
        // ruleid: basalto.javascript.monto-de-la-peticion
        unit_amount: Math.round(Number(req.body.precio) * 100),
        product_data: { name: "Pedido" },
      },
      quantity: 1,
    }],
    mode: "payment",
    success_url: "https://tienda.ejemplo.com/exito",
    cancel_url: "https://tienda.ejemplo.com/cancelado",
  });
  res.json({ url: sesion.url });
});

app.post("/pagar-consulta", async (req, res) => {
  res.json({
    secreto: (await stripe.paymentIntents.create({
      // ruleid: basalto.javascript.monto-de-la-peticion
      amount: parseInt(req.query.monto, 10),
      currency: "usd",
    })).client_secret,
  });
});

app.post("/seguro/comprar", async (req, res) => {
  const producto = await Producto.findByPk(req.body.productoId);
  const intento = await stripe.paymentIntents.create({
    // ok: basalto.javascript.monto-de-la-peticion
    amount: producto.precioCentavos,
    currency: "usd",
  });
  res.json({ secreto: intento.client_secret });
});

app.post("/seguro/plan", async (req, res) => {
  const intento = await stripe.paymentIntents.create({
    // ok: basalto.javascript.monto-de-la-peticion
    amount: PRECIOS[req.body.plan],
    currency: "usd",
  });
  res.json({ secreto: intento.client_secret });
});

app.post("/seguro/donar", async (req, res) => {
  const monto = Number(req.body.monto);
  if (monto < MINIMO || monto > MAXIMO) {
    return res.status(400).json({ error: "monto fuera de rango" });
  }
  // ok: basalto.javascript.monto-de-la-peticion
  const intento = await stripe.paymentIntents.create({ amount: monto, currency: "usd" });
  res.json({ secreto: intento.client_secret });
});

module.exports = app;
