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
const getEvent = db.prepare("SELECT amount, ref FROM events WHERE id = ?");
const MAX_AMOUNT = 1_000_000; // lab placeholder; real limits come from the provider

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
app.set("trust proxy", "loopback");

const WINDOW_MS = 60_000;
const MAX_REQUESTS = 30;
const hits = new Map<string, { count: number; windowStart: number }>();

function rateLimit(req: express.Request, res: express.Response, next: express.NextFunction) {
  const ip = req.ip ?? "unknown";
  const now = Date.now();
  const entry = hits.get(ip);

  if (!entry || now - entry.windowStart >= WINDOW_MS) {
    hits.set(ip, { count: 1, windowStart: now });
    next();
    return;
  }

  entry.count += 1;
  if (entry.count > MAX_REQUESTS) {
    console.log("RATE LIMITED:", ip);
    res.set("Retry-After", String(Math.ceil((entry.windowStart + WINDOW_MS - now) / 1000)));
    res.sendStatus(429);
    return;
  }
  next();
}

setInterval(() => {
  const now = Date.now();
  for (const [ip, entry] of hits) {
    if (now - entry.windowStart >= WINDOW_MS) hits.delete(ip);
  }
}, WINDOW_MS);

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
  rateLimit,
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
      event.id.length < 1 ||
      event.id.length > 100 ||
      typeof event.ref !== "string" ||
      event.ref.length > 200 ||
      !Number.isSafeInteger(event.amount) ||
      event.amount < 1 ||
      event.amount > MAX_AMOUNT
    ) {
      console.log("REJECTED: missing or invalid fields");
      res.sendStatus(400);
      return;
    }

    const result = insertEvent.run(event.id, event.amount, event.ref, new Date().toISOString());
    if (Number(result.changes) === 0) {
      const existing = getEvent.get(event.id) as any;
      if (existing && (existing.amount !== event.amount || existing.ref !== event.ref)) {
        console.log("CONFLICT: same id, different content:", event.id);
        res.sendStatus(409);
        return;
      }
      console.log("DUPLICATE ignored:", event.id);
      res.sendStatus(200);
      return;
    }

    console.log("ACCEPTED and queued:", event);
    res.sendStatus(200);
  }
);

app.listen(3000, "127.0.0.1", () => console.log("Listening on 127.0.0.1:3000"));
