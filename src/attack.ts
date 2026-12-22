import crypto from "node:crypto";

const TARGET = process.env.WEBHOOK_URL ?? "http://127.0.0.1:3000/webhooks/payments";
const SECRET = process.env.WEBHOOK_SECRET ?? "";
const run = Date.now().toString(36);

function sign(timestamp: number, body: string): string {
  return crypto.createHmac("sha256", SECRET).update(`${timestamp}.${body}`).digest("hex");
}

type Options = {
  contentType?: string;
  timestamp?: number;
  method?: string;
};

async function attack(label: string, body: string, opts: Options = {}) {
  const ts = opts.timestamp ?? Math.floor(Date.now() / 1000);
  const method = opts.method ?? "POST";
  const headers: Record<string, string> = {
    "Content-Type": opts.contentType ?? "application/json",
    "x-timestamp": String(ts),
    "x-signature": sign(ts, body),
  };
  try {
    const res = await fetch(TARGET, {
      method,
      headers,
      body: method === "GET" ? undefined : body,
    });
    console.log(label.padEnd(36), "->", res.status);
  } catch (err) {
    console.log(label.padEnd(36), "-> ERROR", (err as Error).message);
  }
}

const ev = (id: string, amount: unknown) => JSON.stringify({ id, amount, ref: "attack" });

async function main() {
  await attack("1 baseline valid", ev(`a1_${run}`, 100));
  await attack("2a duplicate id (first)", ev(`a2_${run}`, 100));
  await attack("2b same id, different amount", ev(`a2_${run}`, 999));
  await attack("3 signed but not JSON", "this is not json");
  await attack("4 wrong content type", ev(`a4_${run}`, 100), { contentType: "text/plain" });
  await attack("5 empty body", "");
  await attack("6 oversized body (20 KB)", JSON.stringify({ id: `a6_${run}`, amount: 100, ref: "x".repeat(20000) }));
  await attack("7 amount as string", ev(`a7_${run}`, "100"));
  await attack("8 fractional amount", ev(`a8_${run}`, 10.5));
  await attack("9 negative amount", ev(`a9_${run}`, -500));
  await attack("10 zero amount", ev(`a10_${run}`, 0));
  await attack("11 huge amount (1e21)", ev(`a11_${run}`, 1e21));
  await attack("12 empty id", ev("", 100));
  await attack("13 timestamp one hour ahead", ev(`a13_${run}`, 100), { timestamp: Math.floor(Date.now() / 1000) + 3600 });
  await attack("14 GET instead of POST", "", { method: "GET" });
  await attack("15 newline in id (log forging)", ev(`a15_${run}\nFORGED LOG LINE`, 100));
}

main();
