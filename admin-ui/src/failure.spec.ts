import { describe, expect, it } from "vitest";
import { failureText, readFailure } from "./failure";

describe("config failure diagnostics", () => {
  it("renders only known values", () => {
    const f = readFailure({ resource: "ruleProvider", stage: "apply", reason: "timeout" });
    expect(failureText(f, "en")).toBe("Rule provider · Apply · Timed out");
    expect(failureText(f, "zh")).toBe("规则集 · 应用 · 超时");
  });

  it("drops unknown and free-form values", () => {
    const f = readFailure({ resource: "https://x.test/?token=1", stage: "apply", reason: "unknown" });
    expect(failureText(f, "en")).toBe("Apply");
    expect(readFailure({ reason: "constructor" })).toBeUndefined();
    expect(readFailure(undefined)).toBeUndefined();
  });
});
