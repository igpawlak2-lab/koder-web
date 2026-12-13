import {
  isReservedAccountCode,
  normalizeAccountCode,
  validateAccountCode,
} from "./account-code.ts";

Deno.test("account codes normalize case, edge whitespace, and canonical Unicode", () => {
  const composed = normalizeAccountCode("  MAŁPA ");
  const decomposed = normalizeAccountCode(" Ma\u0142pa ");
  if (composed !== "małpa" || composed !== decomposed) {
    throw new Error("account code normalization is not stable");
  }
});

Deno.test("arbitrary Unicode account codes remain allowed", () => {
  const code = validateAccountCode("  Zażółć Gęślą  ");
  if (code !== "Zażółć Gęślą" || isReservedAccountCode(code)) {
    throw new Error("valid arbitrary account code was rejected or changed");
  }
});

Deno.test("reserved codes are rejected regardless of case and surrounding whitespace", () => {
  for (const code of ["admin2", " ADMIN2 ", "KODY", " kody "]) {
    if (!isReservedAccountCode(code)) throw new Error(`reserved code was not recognized: ${code}`);
  }
});

Deno.test("empty, oversized, and control-character account codes are invalid", () => {
  for (const code of ["  ", "x".repeat(65), "safe\u0000code"]) {
    let rejected = false;
    try {
      validateAccountCode(code);
    } catch {
      rejected = true;
    }
    if (!rejected) throw new Error("invalid account code was accepted");
  }
});
