const ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
export const MIN_PASSWORD = 8;

/** A random password with no look-alike characters. Rejection sampling keeps every character equally likely. */
export function generatePassword(length = 20, fill: (buf: Uint32Array<ArrayBuffer>) => void = (b) => { crypto.getRandomValues(b); }): string {
  const n = ALPHABET.length;
  const limit = Math.floor(0x100000000 / n) * n;
  let out = "";
  const buf = new Uint32Array(length * 2);
  while (out.length < length) {
    fill(buf);
    for (const v of buf) {
      if (v < limit && out.length < length) out += ALPHABET[v % n];
    }
  }
  return out;
}
