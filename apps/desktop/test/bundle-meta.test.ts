import { describe, expect, it } from "vitest";
import {
  DESKTOP_BUNDLE_IDENTIFIER,
  DESKTOP_PRODUCT_NAME,
  DESKTOP_VAULT_EXTENSION,
} from "../src/bundle-meta";

describe("OpenPass desktop bundle metadata", () => {
  it("uses the OpenPass product name, reverse-DNS identifier, and .opvault association", () => {
    expect(DESKTOP_PRODUCT_NAME).toBe("OpenPass");
    expect(DESKTOP_BUNDLE_IDENTIFIER).toBe("app.openpass.desktop");
    expect(DESKTOP_VAULT_EXTENSION).toBe("opvault");
  });
});
