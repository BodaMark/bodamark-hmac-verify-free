import { createHmac, timingSafeEqual } from "node:crypto";

function safeHexEqual(a: string, b: string): boolean {
  if (!/^[0-9a-fA-F]+$/.test(a) || !/^[0-9a-fA-F]+$/.test(b) || a.length !== b.length || a.length === 0) {
    return false;
  }
  return timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
}

export function verifyStripeSignature(
  rawBody: string | Buffer,
  header: string | null | undefined,
  secret: string,
  toleranceSeconds = 300,
  nowSeconds = Math.floor(Date.now() / 1000)
): { valid: boolean; reason?: string } {
  if (!header || !secret) return { valid: false, reason: "Missing signature or secret" };
  let ts = 0;
  const sigs: string[] = [];
  for (const part of header.split(",")) {
    const [k, v] = part.trim().split("=", 2);
    if (k === "t" && v) ts = Number(v);
    if (k === "v1" && v) sigs.push(v);
  }
  if (!ts || sigs.length === 0) return { valid: false, reason: "Malformed header" };
  if (Math.abs(nowSeconds - ts) > toleranceSeconds) return { valid: false, reason: "Replay expired" };
  const body = Buffer.isBuffer(rawBody) ? rawBody.toString("utf8") : rawBody;
  const expected = createHmac("sha256", secret).update(`${ts}.${body}`).digest("hex");
  return sigs.some((s) => safeHexEqual(s, expected))
    ? { valid: true }
    : { valid: false, reason: "Signature mismatch" };
}

export function verifyLemonSqueezySignature(
  rawBody: string | Buffer,
  header: string | null | undefined,
  secret: string
): { valid: boolean; reason?: string } {
  if (!header || !secret) return { valid: false, reason: "Missing signature or secret" };
  const expected = createHmac("sha256", secret).update(rawBody).digest("hex");
  return safeHexEqual(header.trim(), expected)
    ? { valid: true }
    : { valid: false, reason: "Signature mismatch" };
}
