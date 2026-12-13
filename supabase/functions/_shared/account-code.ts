export const RESERVED_ACCOUNT_CODES = Object.freeze(["admin2", "kody"]);

export class InvalidAccountCodeError extends Error {
  constructor() {
    super("invalid_account_code");
  }
}

export function normalizeAccountCode(value: unknown): string {
  return String(value ?? "").normalize("NFC").trim().toLocaleLowerCase("pl-PL");
}

export function validateAccountCode(value: unknown): string {
  const accountCode = String(value ?? "").normalize("NFC").trim();
  const normalized = normalizeAccountCode(accountCode);
  if (!normalized || [...accountCode].length > 64 || /[\u0000-\u001f\u007f-\u009f]/u.test(accountCode)) {
    throw new InvalidAccountCodeError();
  }
  return accountCode;
}

export function isReservedAccountCode(value: unknown): boolean {
  const normalized = normalizeAccountCode(value);
  return RESERVED_ACCOUNT_CODES.some((code) => normalizeAccountCode(code) === normalized);
}
