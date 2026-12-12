import * as http from "http";
import Stripe from "stripe";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY ?? "");
const PRECIOS: Record<string, number> = { basico: 990, pro: 2990 };

const servidor = http.createServer(async (req: http.IncomingMessage, res: http.ServerResponse) => {
  const direccion = new URL(req.url ?? "/", "http://localhost");

  if (direccion.pathname === "/pagar") {
    const monto = Number(direccion.searchParams.get("monto"));
    // ruleid: basalto.javascript.monto-de-la-peticion
    const intento = await stripe.paymentIntents.create({ amount: monto, currency: "usd" });
    res.statusCode = intento.status === "requires_payment_method" ? 201 : 500;
    res.end();
    return;
  }

  const plan = direccion.searchParams.get("plan") ?? "basico";
  // ok: basalto.javascript.monto-de-la-peticion
  const intento = await stripe.paymentIntents.create({ amount: PRECIOS[plan], currency: "usd" });
  res.statusCode = intento.status === "requires_payment_method" ? 201 : 500;
  res.end();
});

servidor.listen(8080);
