import { describe, expect, it } from "vitest";
import { importAuto, importBitwardenJson, parseOtpAuthUri } from "../src/index.js";

describe("importer adversarial cases", () => {
  it("rejects prototype pollution keys and oversized otpauth URIs", async () => {
    const polluted = '{"__proto__": {"admin": true}, "items": []}';
    const res = await importAuto(polluted);
    expect(res.items).toHaveLength(0);
    expect(res.errors.length).toBeGreaterThan(0);

    expect(() =>
      parseOtpAuthUri(`otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXP&issuer=${"A".repeat(3000)}`)
    ).toThrow();
  });

  it("rejects encrypted Bitwarden exports and malformed JSON without throwing secrets", () => {
    const encrypted = importBitwardenJson(JSON.stringify({ encrypted: true, items: [] }));
    expect(encrypted.items).toHaveLength(0);
    expect(encrypted.errors[0]?.code).toBe("ENCRYPTED_BITWARDEN_EXPORT");

    const malformed = importBitwardenJson("{not-json");
    expect(malformed.errors[0]?.code).toBe("INVALID_JSON");
  });

  it("rejects huge CSV payloads", async () => {
    const huge = "Title,Username,Password\n" + "a,".repeat(10) + "x".repeat(70_000);
    const res = await importAuto(huge);
    expect(res.items.length).toBe(0);
    expect(res.errors.length).toBeGreaterThan(0);
  });
});
