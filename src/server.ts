import express from "express";
import crypto from "node:crypto";
import { DatabaseSync } from "node:sqlite";

const SECRET: string = process.env.WEBHOOK_SECRET ?? "";
if (!SECRET) {
  console.error("WEBHOOK_SECRET is not set");
  process.exit(1);
}

const db = new DatabaseSync("webhook-lab.db");
db.exec(`
  CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY,
    amount INTEGER NOT NULL,
    ref TEXT NOT NULL,
    received_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    processed_at TEXT
  )
`);
const insertEvent = db.prepare(
  "INSERT OR IGNORE INTO events (id, amount, ref, received_at) VALUES (?, ?, ?, ?)"
);
const pendingStmt = db.prepare(
  "SELECT id, amount, ref FROM events WHERE status = 'pending' ORDER BY received_at LIMIT 10"
);
const markDone = db.prepare(
  "UPDATE events SET status = 'processed', processed_at = ? WHERE id = ?"
);

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

let busy = false;
async function processPending() {
  if (busy) return;
  busy = true;
  try {
    const rows = pendingStmt.all() as any[];
    for (const row of rows) {
      console.log("PROCESSING:", row.id);
      await sleep(3000); // stand-in for slow work
      markDone.run(new Date().toISOString(), row.id);
      console.log("PROCESSED:", row.id);
    }
  } finally {
    busy = false;
  }
}
setInterval(processPending, 1000);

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

    let event: any;
    try {
      event = JSON.parse(req.body.toString("utf8"));
    } catch {
      console.log("REJECTED: signed but not valid JSON");
      res.sendStatus(400);
      return;
    }

    if (
      typeof event.id !== "string" ||
      typeof event.ref !== "string" ||
      !Number.isInteger(event.amount)
    ) {
      console.log("REJECTED: missing or invalid fields");
      res.sendStatus(400);
      return;
    }

    const result = insertEvent.run(event.id, event.amount, event.ref, new Date().toISOString());
    if (Number(result.changes) === 0) {
      console.log("DUPLICATE ignored:", event.id);
      res.sendStatus(200);
      return;
    }

    console.log("ACCEPTED and queued:", event);
    res.sendStatus(200);
  }
);

app.listen(3000, "127.0.0.1", () => console.log("Listening on 127.0.0.1:3000"));