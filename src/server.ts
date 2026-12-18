import express from "express";
import crypto from "node:crypto";

const SECRET: string = process.env.WEBHOOK_SECRET ?? "";
if (!SECRET) {
  console.error("WEBHOOK_SECRET is not set");
  process.exit(1);
}

const app = express();

function verify(rawBody: Buffer, timestamp?: string, signature?: string): string | null {
  if (!timestamp || !signature) return "missing headers";

  const age = Math.abs(Date.now() / 1000 - Number(timestamp));
  if (!(age <= 300)) return "timestamp too old or invalid";

  const expected = crypto
    .createHmac("sha256", SECRET)
    .update(`${timestamp}.`)
    .update(rawBody)
    .digest("hex");

  const a = Buffer.from(expected);
  const b = Buffer.from(signature);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return "bad signature";

  return null;
}

app.post(
  "/webhooks/payments",
  express.raw({ type: "application/json", limit: "10kb" }),
  (req, res) => {
    if (!Buffer.isBuffer(req.body)) {
      console.log("REJECTED: body not JSON");
      res.sendStatus(400);
      return;
    }

    const reason = verify(req.body, req.header("x-timestamp"), req.header("x-signature"));
    if (reason) {
      console.log("REJECTED:", reason);
      res.sendStatus(401);
      return;
    }

    try {
      const event = JSON.parse(req.body.toString("utf8"));
      console.log("ACCEPTED:", event);
      res.sendStatus(200);
    } catch {
      console.log("REJECTED: signed but not valid JSON");
      res.sendStatus(400);
    }
  }
);

app.listen(3000, () => console.log("Listening on port 3000"));