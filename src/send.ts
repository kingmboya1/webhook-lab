import crypto from "node:crypto";

async function main() {
  const secret = process.env.WEBHOOK_SECRET ?? "";
  const mode = process.argv[2] ?? "valid";
  const id = process.argv[3] ?? crypto.randomUUID();

  const body = JSON.stringify({ id, amount: 100, ref: "test1" });
  let timestamp = Math.floor(Date.now() / 1000);
  if (mode === "stale") timestamp -= 3600;

  const signature = crypto
    .createHmac("sha256", secret)
    .update(`${timestamp}.${body}`)
    .digest("hex");

  const sentBody = mode === "tampered" ? body.replace("100", "999999") : body;

  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (mode !== "unsigned") {
    headers["x-timestamp"] = String(timestamp);
    headers["x-signature"] = signature;
  }

  const start = Date.now();
  const url = process.env.WEBHOOK_URL ?? "http://127.0.0.1:3000/webhooks/payments";
  const res = await fetch(url, {
    method: "POST",
    headers,
    body: sentBody,
  });
  console.log(mode, id, "->", res.status, `${Date.now() - start}ms`);
}

main();