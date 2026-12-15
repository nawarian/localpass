/**
 * Derived-key encryption: unlock once, then load/save without Argon2id,
 * reusing the vault's salt. Every blob must still open with the password
 * from scratch (decrypt / loadStore) and in the Go CLI (cross-check below).
 */
import { readFileSync, writeFileSync } from "node:fs";
import { beforeEach, describe, expect, it, vi } from "vitest";

// Count KDF runs: wrap the exported deriveKey, which is what vault-key.ts
// calls. (crypto.ts's own encrypt/decrypt use their local binding.)
vi.mock("./crypto.js", async (importOriginal) => {
  const mod = await importOriginal<typeof import("./crypto.js")>();
  return { ...mod, deriveKey: vi.fn(mod.deriveKey) };
});

import { DecryptError, decrypt, deriveKey, encrypt } from "./crypto.js";
import { loadStore, loadStoreWithKey, saveStore, saveStoreWithKey, unlockStore } from "./store.js";
import {
  SALT_LEN,
  SaltMismatchError,
  decryptWithKey,
  deriveVaultKey,
  encryptWithKey,
  saltOf,
} from "./vault-key.js";
import type { Vault } from "./vault.js";

const kdf = vi.mocked(deriveKey);
const PW = "correct horse battery staple";
const T = 60_000; // real Argon2id

function sampleVault(): Vault {
  return {
    version: 1,
    entries: {
      github: {
        metadata: { username: "alice", password: "s3cret" },
        created_at: "2026-12-15T10:00:00.000Z",
        updated_at: "2026-12-15T10:00:00.000Z",
      },
    },
  };
}

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const nonceOf = (b: Uint8Array) => hex(b.subarray(SALT_LEN, SALT_LEN + 12));

beforeEach(() => {
  kdf.mockClear();
});

describe("derived-key saves", () => {
  it("unlocks with one KDF run, then saves and reloads with none, keeping the salt", async () => {
    const original = await saveStore(sampleVault(), PW);

    const { vault, key } = await unlockStore(original, PW);
    expect(kdf).toHaveBeenCalledTimes(1);
    expect(hex(key.salt)).toBe(hex(saltOf(original)));
    kdf.mockClear();

    vault.entries.gitlab = { metadata: { password: "x" }, created_at: "a", updated_at: "a" };
    const saved1 = await saveStoreWithKey(vault, key);
    const reloaded = await loadStoreWithKey(saved1, key);
    delete reloaded.entries.github;
    const saved2 = await saveStoreWithKey(reloaded, key);
    expect(kdf).not.toHaveBeenCalled();

    // Same salt for the whole epoch, a fresh nonce on every save.
    expect(hex(saltOf(saved1))).toBe(hex(saltOf(original)));
    expect(hex(saltOf(saved2))).toBe(hex(saltOf(original)));
    expect(nonceOf(saved1)).not.toBe(nonceOf(saved2));
    expect(nonceOf(saved1)).not.toBe(nonceOf(original));

    // Opens with the password from scratch, like an older client would.
    const fromScratch = await loadStore(saved2, PW);
    expect(Object.keys(fromScratch.entries)).toEqual(["gitlab"]);
    expect(fromScratch.entries.gitlab.id).toBeTruthy(); // saveStoreWithKey ran ensureIds
  }, T);

  it("encryptWithKey output decrypts with the password via decrypt()", async () => {
    const key = await deriveVaultKey(PW);
    const blob = await encryptWithKey(new TextEncoder().encode("hello"), key);
    expect(new TextDecoder().decode(await decrypt(blob, PW))).toBe("hello");
  }, T);

  it("reads blobs written by the password API (salt taken from the blob)", async () => {
    const blob = await encrypt(new TextEncoder().encode("hi"), PW);
    const key = await deriveVaultKey(PW, saltOf(blob));
    expect(new TextDecoder().decode(await decryptWithKey(blob, key))).toBe("hi");
  }, T);

  it("gives a new vault a fresh salt", async () => {
    const a = await unlockStore(undefined, PW);
    const b = await unlockStore(new Uint8Array(), PW);
    expect(a.vault.entries).toEqual({});
    expect(a.key.salt).toHaveLength(SALT_LEN);
    expect(hex(a.key.salt)).not.toBe(hex(b.key.salt));
  }, T);
});

describe("failures", () => {
  it("reports a wrong password at unlock as WRONG_PASSWORD", async () => {
    const blob = await saveStore(sampleVault(), PW);
    const err = await unlockStore(blob, "nope").catch((e) => e);
    expect(err).toBeInstanceOf(DecryptError);
    expect(err.code).toBe("WRONG_PASSWORD");
  }, T);

  it("refuses a blob with another salt instead of trying the key", async () => {
    const key = await deriveVaultKey(PW);
    const other = await encrypt(new TextEncoder().encode("x"), PW); // fresh salt
    await expect(decryptWithKey(other, key)).rejects.toBeInstanceOf(SaltMismatchError);
  }, T);

  it("fails GCM authentication on tampered data", async () => {
    const key = await deriveVaultKey(PW);
    const blob = await encryptWithKey(new TextEncoder().encode("x"), key);
    blob[blob.length - 1] ^= 1;
    const err = await decryptWithKey(blob, key).catch((e) => e);
    expect(err).toBeInstanceOf(DecryptError);
    expect(err.code).toBe("WRONG_PASSWORD");
  }, T);

  it("rejects short data", async () => {
    const key = await deriveVaultKey(PW);
    await expect(decryptWithKey(new Uint8Array(10), key)).rejects.toMatchObject({ code: "INVALID_CIPHERTEXT" });
  }, T);
});

describe("password change", () => {
  it("re-derives under a new salt; the old key and password stop working", async () => {
    const { vault, key: oldKey } = await unlockStore(await saveStore(sampleVault(), PW), PW);
    kdf.mockClear();

    const newKey = await deriveVaultKey("new password"); // no salt → new epoch
    expect(kdf).toHaveBeenCalledTimes(1);
    expect(hex(newKey.salt)).not.toBe(hex(oldKey.salt));

    const rekeyed = await saveStoreWithKey(vault, newKey);
    await expect(loadStoreWithKey(rekeyed, oldKey)).rejects.toBeInstanceOf(SaltMismatchError);
    await expect(loadStore(rekeyed, PW)).rejects.toMatchObject({ code: "WRONG_PASSWORD" });
    expect((await loadStore(rekeyed, "new password")).entries.github.metadata.password).toBe("s3cret");
  }, T);
});

// ---------- cross-check with the Go CLI ----------
//
// salt-reuse-ts.json is written here and read by the Go tests
// (cli/internal/store/key_test.go); salt-reuse-go.json the other way round.
// Regenerate with LOCALPASS_WRITE_FIXTURES=1.

interface Fixture {
  password: string;
  blobs: string[]; // base64; consecutive saves under one key
}

const TS_FIXTURE = new URL("../testdata/salt-reuse-ts.json", import.meta.url);
const GO_FIXTURE = new URL("../../cli/internal/store/testdata/salt-reuse-go.json", import.meta.url);
const b64 = (b: Uint8Array) => Buffer.from(b).toString("base64");
const unb64 = (s: string) => new Uint8Array(Buffer.from(s, "base64"));

describe("Go CLI cross-check", () => {
  it.runIf(process.env.LOCALPASS_WRITE_FIXTURES === "1")("writes the TS fixture", async () => {
    const { vault, key } = await unlockStore(await saveStore(sampleVault(), PW), PW);
    const first = await saveStoreWithKey(vault, key);
    vault.entries.github.metadata.password = "changed";
    const second = await saveStoreWithKey(vault, key);
    const fx: Fixture = { password: PW, blobs: [b64(first), b64(second)] };
    writeFileSync(TS_FIXTURE, JSON.stringify(fx, null, 2) + "\n");
  }, T);

  it("reads Go salt-reusing saves with the password and with one derived key", async () => {
    const fx: Fixture = JSON.parse(readFileSync(GO_FIXTURE, "utf8"));
    const blobs = fx.blobs.map(unb64);
    expect(blobs.length).toBeGreaterThanOrEqual(2);
    expect(new Set(blobs.map((b) => hex(saltOf(b)))).size).toBe(1);
    expect(new Set(blobs.map(nonceOf)).size).toBe(blobs.length);

    const fromScratch = await loadStore(blobs[blobs.length - 1], fx.password);
    expect(fromScratch.entries.github.metadata.password).toBe("changed");

    const { key } = await unlockStore(blobs[0], fx.password);
    kdf.mockClear();
    for (const b of blobs) await loadStoreWithKey(b, key);
    expect(kdf).not.toHaveBeenCalled();
  }, T);
});
