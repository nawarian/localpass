/**
 * Load / save vault from encrypted byte data.
 *
 * Port of cli/internal/store/persist.go
 */

import { decrypt, encrypt } from "./crypto.js";
import { decryptWithKey, deriveVaultKey, encryptWithKey, saltOf, type VaultKey } from "./vault-key.js";
import type { Vault } from "./vault.js";
import { SUPPORTED_VAULT_VERSION, ensureIds, newVault } from "./vault.js";

/** Saving a vault newer than SUPPORTED_VAULT_VERSION was refused. */
export class VaultVersionError extends Error {
  constructor(public readonly version: number) {
    super(
      `This vault was saved by a newer LocalPass (format v${version}; this version supports v${SUPPORTED_VAULT_VERSION}). ` +
        "Update LocalPass to make changes.",
    );
    this.name = "VaultVersionError";
  }
}

/**
 * Decrypt and parse a vault from raw encrypted bytes.
 * If data is empty/undefined, returns a new empty vault.
 */
export async function loadStore(
  data: Uint8Array | undefined,
  primaryPassword: string
): Promise<Vault> {
  if (!data || data.length === 0) {
    return newVault();
  }

  return parseVault(await decrypt(data, primaryPassword));
}

function parseVault(plaintext: Uint8Array): Vault {
  const vault: Vault = JSON.parse(new TextDecoder().decode(plaintext));
  if (!vault.entries) {
    vault.entries = {};
  }
  return vault;
}

function serializeVault(vault: Vault): Uint8Array {
  if (vault.version > SUPPORTED_VAULT_VERSION) throw new VaultVersionError(vault.version);
  ensureIds(vault);
  return new TextEncoder().encode(JSON.stringify(vault));
}

/**
 * Serialize, encrypt, and return a vault as encrypted bytes. Throws
 * VaultVersionError for a vault newer than SUPPORTED_VAULT_VERSION. Entries
 * without an ID get one, in place (see ensureIds), so the caller's copy
 * matches what was saved.
 */
export async function saveStore(
  vault: Vault,
  primaryPassword: string
): Promise<Uint8Array> {
  return await encrypt(serializeVault(vault), primaryPassword);
}

/**
 * Unlock: derive the key from the password and the blob's own salt (one KDF
 * run) and decrypt. Returns the key so later loads and saves can skip the
 * KDF. For empty data (no vault yet) returns a new vault and a key with a
 * fresh salt.
 */
export async function unlockStore(
  data: Uint8Array | undefined,
  primaryPassword: string,
): Promise<{ vault: Vault; key: VaultKey }> {
  if (!data || data.length === 0) {
    return { vault: newVault(), key: await deriveVaultKey(primaryPassword) };
  }
  const key = await deriveVaultKey(primaryPassword, saltOf(data));
  return { vault: parseVault(await decryptWithKey(data, key)), key };
}

/**
 * Decrypt and parse with an already-derived key (no KDF). Throws
 * SaltMismatchError when the blob was re-salted since the key was derived.
 */
export async function loadStoreWithKey(data: Uint8Array | undefined, key: VaultKey): Promise<Vault> {
  if (!data || data.length === 0) return newVault();
  return parseVault(await decryptWithKey(data, key));
}

/**
 * Like saveStore, but encrypts under an already-derived key, reusing its salt
 * (fresh nonce, no KDF). The output decrypts with the password as usual.
 */
export async function saveStoreWithKey(vault: Vault, key: VaultKey): Promise<Uint8Array> {
  return await encryptWithKey(serializeVault(vault), key);
}
