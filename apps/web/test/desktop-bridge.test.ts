import { describe, expect, it } from "vitest";
import { isDesktopApp } from "../src/lib/desktop";

describe("desktop bridge", () => {
  it("stays inactive in the standalone Web/PWA runtime", () => {
    expect(isDesktopApp()).toBe(false);
  });
});
