/**
 * A log id is a UUID padded left (ADR-0076): a 32-byte id whose high 16
 * bytes are not zero is refused, never read as its low half.
 */
import { describe, expect, it } from "vitest";
import { logIdProblem } from "../../src/core/log-id.js";

const UUID = "3f1c2d4e-5a6b-4c7d-8e9f-0a1b2c3d4e5f";
const HEX32 = UUID.replace(/-/g, "");

describe("logIdProblem", () => {
  it.each([
    ["a UUID", UUID],
    ["its 32 hex digits", HEX32],
    ["the 32-byte padded form", `${"0".repeat(32)}${HEX32}`],
    ["the padded form with 0x", `0x${"0".repeat(32)}${HEX32}`],
    ["upper case", UUID.toUpperCase()],
  ])("accepts %s", (_what, value) => {
    expect(logIdProblem(value)).toBeUndefined();
  });

  it.each([
    ["a non-zero high half", `${"0".repeat(31)}1${HEX32}`],
    ["a high half that is the UUID repeated", `${HEX32}${HEX32}`],
  ])("refuses %s, naming the padding rule", (_what, value) => {
    expect(logIdProblem(value)).toMatch(/non-zero high half/);
  });

  it.each([
    ["empty", ""],
    ["not hex", "not-a-log-id"],
    ["16 hex digits", "0123456789abcdef"],
    ["48 hex digits", "0".repeat(48)],
  ])("refuses %s", (_what, value) => {
    expect(logIdProblem(value)).toMatch(/not a log id/);
  });
});
