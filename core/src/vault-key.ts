/**
 * Key-level encryption: derive the Argon2id key once, then encrypt and
 * decrypt with it directly.
 *
 * Same wire format as crypto.ts (salt (16) || nonce (12) || ciphertext ||
 * auth_tag) and the Go CLI, so every blob written here is readable by
 * `decrypt(data, password)` and by older clients. The only difference is
 * that a save can reuse the salt the vault already has instead of picking a
 * new one, which lets the caller skip the KDF on every save after unlock.
 *
 * Reusing the salt keeps the key the same for a "salt epoch"; every
 * encryption still gets a fresh random 96-bit nonce, so AES-GCM nonce
 * collisions stay negligible far beyond realistic save counts. A password
 * change must call deriveVaultKey(newPassword) without a salt, which picks a
 * new salt and so a new epoch.
 */

import { DecryptError, deriveKey } from "./crypto.js";

export const SALT_LEN = 16;
const NONCE_LEN = 12;

/** A derived AES-256 key together with the salt it was derived from. */
export interface VaultKey {
  key: Uint8Array;
  salt: Uint8Array;
}

/**
 * The blob was encrypted with a different salt than the key's, i.e. by a
 * client that picked a new salt (a password change, or a save by an older
 * LocalPass). The key can't decrypt it; derive again from the password.
 */
export class SaltMismatchError extends Error {
  constructor() {
    super("The vault was re-encrypted with a new salt (password change or an older LocalPass); unlock again.");
    this.name = "SaltMismatchError";
  }
}

/**
 * Derive a vault key from the primary password. Pass the salt of an existing
 * blob to get the key that opens it; omit it (new vault, password change) to
 * pick a fresh random salt. Runs Argon2id, so this is the expensive step.
 */
export async function deriveVaultKey(password: string, salt?: Uint8Array): Promise<VaultKey> {
  const s = salt ? new Uint8Array(salt) : crypto.getRandomValues(new Uint8Array(SALT_LEN));
  if (s.length !== SALT_LEN) throw new Error(`salt must be ${SALT_LEN} bytes`);
  // `await` works whether deriveKey is sync (noble) or async (WASM).
  const key = await deriveKey(password, s);
  return { key: new Uint8Array(key), salt: s };
}

/** The salt a blob was encrypted with. */
export function saltOf(data: Uint8Array): Uint8Array {
  if (data.length < SALT_LEN + NONCE_LEN) {
    throw new DecryptError("ciphertext is too short", "INVALID_CIPHERTEXT");
  }
  return data.slice(0, SALT_LEN);
}

function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/** True when `data` was encrypted under `vk`'s salt (so `vk` may open it). */
export function hasSalt(data: Uint8Array, vk: VaultKey): boolean {
  return data.length >= SALT_LEN + NONCE_LEN && equalBytes(data.subarray(0, SALT_LEN), vk.salt);
}

async function importAesKey(vk: VaultKey, usage: KeyUsage): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", new Uint8Array(vk.key) as BufferSource, { name: "AES-GCM" }, false, [usage]);
}

/** Encrypt under an already-derived key: vk.salt || fresh nonce || ct || tag. No KDF. */
export async function encryptWithKey(plaintext: Uint8Array, vk: VaultKey): Promise<Uint8Array> {
  if (vk.salt.length !== SALT_LEN) throw new Error(`salt must be ${SALT_LEN} bytes`);
  const nonce = crypto.getRandomValues(new Uint8Array(NONCE_LEN));
  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce as BufferSource },
    await importAesKey(vk, "encrypt"),
    new Uint8Array(plaintext) as BufferSource,
  );
  const ct = new Uint8Array(encrypted);
  const out = new Uint8Array(SALT_LEN + NONCE_LEN + ct.length);
  out.set(vk.salt, 0);
  out.set(nonce, SALT_LEN);
  out.set(ct, SALT_LEN + NONCE_LEN);
  return out;
}

/**
 * Decrypt with an already-derived key. No KDF. Throws SaltMismatchError when
 * the blob has another salt, DecryptError otherwise (too short, or GCM
 * authentication failed: tampered data or a key for another password).
 */
export async function decryptWithKey(data: Uint8Array, vk: VaultKey): Promise<Uint8Array> {
  saltOf(data); // length check
  if (!hasSalt(data, vk)) throw new SaltMismatchError();
  const nonce = data.subarray(SALT_LEN, SALT_LEN + NONCE_LEN);
  const ct = data.subarray(SALT_LEN + NONCE_LEN);
  try {
    const plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: new Uint8Array(nonce) as BufferSource },
      await importAesKey(vk, "decrypt"),
      new Uint8Array(ct) as BufferSource,
    );
    return new Uint8Array(plain);
  } catch {
    throw new DecryptError("wrong primary password or corrupted data", "WRONG_PASSWORD");
  }
}
