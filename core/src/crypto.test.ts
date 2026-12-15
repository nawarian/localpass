import { argon2id as nobleArgon2id } from "@noble/hashes/argon2";
import { describe, expect, it } from "vitest";
import { decrypt, deriveKey, encrypt } from "./crypto.js";

// Known-answer vectors for the vault KDF (Argon2id t=3, m=64 MiB, p=4,
// 32-byte key). The expected keys come from the Go CLI
// (golang.org/x/crypto/argon2.IDKey); cli/internal/store/crypto_test.go
// pins the same values, so all three implementations agree.
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const VECTORS = [
  {
    password: "correct horse battery staple",
    salt: Uint8Array.from({ length: 16 }, (_, i) => i),
    key: "853b272a44db1421c02962669a55eb0994f3cab385ed1c4c79253eee19bab49e",
  },
  {
    password: "pässwörd 🔑", // non-ASCII: both sides must hash the UTF-8 bytes
    salt: new TextEncoder().encode("localpass-salt!!"),
    key: "8327ce895b87afdd06f031524e9d31619c1b353da9fe34d287e4df5c077f72b3",
  },
];

describe("deriveKey (WASM Argon2id)", () => {
  for (const v of VECTORS) {
    it(`matches the Go CLI for ${JSON.stringify(v.password)}`, async () => {
      expect(hex(await deriveKey(v.password, v.salt))).toBe(v.key);
    });

    // @noble/hashes was the extension's KDF before; it stays as a test
    // oracle so a vault written by an older build still opens.
    it(`matches @noble/hashes for ${JSON.stringify(v.password)}`, async () => {
      const noble = nobleArgon2id(v.password, v.salt, { t: 3, m: 64 * 1024, p: 4, dkLen: 32 });
      expect(hex(await deriveKey(v.password, v.salt))).toBe(hex(noble));
    }, 30_000);
  }

  it("round-trips through encrypt/decrypt", async () => {
    const plaintext = new TextEncoder().encode("hello");
    const blob = await encrypt(plaintext, "pw");
    expect(await decrypt(blob, "pw")).toEqual(plaintext);
    await expect(decrypt(blob, "nope")).rejects.toMatchObject({ code: "WRONG_PASSWORD" });
  });
});
