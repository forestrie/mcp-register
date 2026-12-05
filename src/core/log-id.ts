/**
 * A log id is a UUID padded left with 16 zero bytes (ADR-0076; protocol
 * ADR-0072 D3 rests on the padding). A caller may give the UUID, its 32 hex
 * digits, or the 32-byte (64 hex digit) padded form, with or without `0x`;
 * a 32-byte input whose high 16 bytes are not zero is refused, never read as
 * its low half.
 */

/** Why `value` is not a log id this package will put in a request path, or
 *  `undefined` when it is. */
export function logIdProblem(value: string): string | undefined {
  const hex = value.replace(/-/g, "").replace(/^0x/i, "");
  if (!/^[0-9a-fA-F]+$/.test(hex) || (hex.length !== 32 && hex.length !== 64))
    return `'${value}' is not a log id: give the UUID, or its 32-byte form padded left with 16 zero bytes`;
  if (hex.length === 64 && !/^0{32}/.test(hex))
    return `log id '${value}' has a non-zero high half: a log id is a UUID padded left with 16 zero bytes, so a 32-byte id must begin with 16 zero bytes`;
  return undefined;
}
