import { createHmac } from "node:crypto";
import { describe, expect, it } from "vitest";
import { verifyLemonSqueezySignature, verifyStripeSignature } from "../src/index.js";

describe("@bodamark/hmac-verify-free (MIT)", () => {
  it("verifies valid Stripe & Lemon Squeezy signatures and rejects tampered/expired payloads", () => {
    const now = 1_750_000_000;
    const body = `{"id":"evt_oss_1"}`;
    const sSig = `t=${now},v1=${createHmac("sha256", "sec").update(`${now}.${body}`).digest("hex")}`;
    expect(verifyStripeSignature(body, sSig, "sec", 300, now).valid).toBe(true);
    expect(verifyStripeSignature(body, sSig, "sec", 300, now + 500).valid).toBe(false);

    const lsSig = createHmac("sha256", "ls_sec").update(body).digest("hex");
    expect(verifyLemonSqueezySignature(body, lsSig, "ls_sec").valid).toBe(true);
    expect(verifyLemonSqueezySignature(body + " ", lsSig, "ls_sec").valid).toBe(false);
  });
});
