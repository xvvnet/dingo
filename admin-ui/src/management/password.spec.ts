import { describe, expect, it } from "vitest";
import { MIN_PASSWORD, generatePassword } from "./password";

describe("generatePassword", () => {
  it("makes passwords of the requested length from the unambiguous alphabet", () => {
    const pw = generatePassword();
    expect(pw).toHaveLength(20);
    expect(pw).toMatch(/^[A-HJ-NP-Za-km-z2-9]+$/);
    expect(pw.length).toBeGreaterThanOrEqual(MIN_PASSWORD);
    expect(generatePassword()).not.toBe(pw);
  });

  it("rejects values from the biased tail, so every character stays equally likely", () => {
    const limit = Math.floor(2 ** 32 / 57) * 57; // 57 characters: draws at or above the last whole multiple are redrawn
    const values = [0xffffffff, limit, limit - 1, 57, 1];
    let i = 0;
    const out = generatePassword(3, (buf) => { for (let k = 0; k < buf.length; k++) buf[k] = values[i++ % values.length]!; });
    expect(out).toBe("9AB"); // limit-1 -> index 56, 57 -> index 0, 1 -> index 1
  });
});
