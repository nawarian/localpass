/**
 * Vault persistence + S3 sync shared by the popup and the background.
 *
 * Talks to extension storage directly rather than via runtime messages, so the
 * background can use it too (it can't message its own listener). Every write
 * path (popup save/delete, background sign-up save) runs the same pull →
 * merge → persist → push sequence under `withVaultLock`, so two contexts can't
 * interleave and one clobber the other's change.
 */

import type { Config, Vault } from "@localpass/core";
import { s3Download, s3Upload } from "@localpass/core/dist/s3.js";
import { DecryptError } from "@localpass/core/dist/crypto.js";
import { loadStoreWithKey, saveStoreWithKey, unlockStore } from "@localpass/core/dist/store.js";
import { SaltMismatchError, type VaultKey } from "@localpass/core/dist/vault-key.js";

export const CONFIG_KEY = "localpass:config";
export const VAULT_KEY = "localpass:vault";
export const SESSION_VAULT_KEY = "localpass:cached_vault";
export const SETTINGS_KEY = "localpass:settings";
/** The popup's transient UI snapshot (see popup/lib.ts), wiped with the session. */
export const POPUP_UI_KEY = "localpass:popup_ui";
/** Sliding-expiry bumps, kept apart from the session so a touch never rewrites it. */
export const SESSION_TOUCH_KEY = "localpass:session_touch";
const DEFAULT_AUTO_LOCK_MIN = 5;
const VAULT_LOCK_NAME = "localpass:vault-write";

export interface Settings {
  autoLockMinutes: number;
}

/**
 * The unlocked session, kept in browser.storage.session (memory only, wiped
 * on browser restart, never written to disk).
 *
 * It holds the Argon2id-derived vault key and its salt, never the primary
 * password: the key opens only this vault's current salt epoch, so it can't
 * be replayed against another vault or reveal a password reused elsewhere,
 * and saves reuse it instead of running the KDF again. The key is stored as
 * raw bytes (base64) rather than a non-extractable CryptoKey: storage.session
 * values must survive the extension's serialization between the popup and
 * the background, and a CryptoKey isn't guaranteed to; and anyone who can
 * read this entry already gets the decrypted vault beside it, so
 * non-extractability would add no protection.
 */
export interface CachedVault {
  vault: Vault;
  /** base64 of the 32-byte AES-256 key derived from the primary password. */
  key: string;
  /** base64 of the 16-byte salt the key was derived with (the vault blob's). */
  salt: string;
  /** Random id of this session; a touch record only extends the session it names. */
  sid: string;
  expiresAt: number;
}

/**
 * A sliding-expiry bump for the session `sid`. It lives under its own key, so
 * touching never writes the session (key, salt or vault): a touch racing a
 * Lock can't bring the session back, and one racing a save can't write an
 * older vault over the newer one. A record naming another sid is ignored.
 */
interface SessionTouch {
  sid: string;
  expiresAt: number;
}

/** A valid, unexpired session. */
export interface Session {
  vault: Vault;
  key: VaultKey;
}

export type Result = { ok: true } | { ok: false; error: string };

// ---------- settings & storage ----------

export async function getSettings(): Promise<Settings> {
  const result = await browser.storage.local.get(SETTINGS_KEY);
  const stored = result[SETTINGS_KEY] as Partial<Settings> | undefined;
  const min = stored?.autoLockMinutes;
  return {
    autoLockMinutes: typeof min === "number" && min > 0 ? min : DEFAULT_AUTO_LOCK_MIN,
  };
}

export async function loadConfig(): Promise<Config | null> {
  const result = await browser.storage.local.get(CONFIG_KEY);
  return (result[CONFIG_KEY] as Config) ?? null;
}

export async function getVaultBytesB64(): Promise<string | null> {
  const result = await browser.storage.local.get(VAULT_KEY);
  return (result[VAULT_KEY] as string | undefined) ?? null;
}

export async function setVaultBytesB64(b64: string, keepSession = false): Promise<void> {
  await browser.storage.local.set({ [VAULT_KEY]: b64 });
  if (!keepSession) {
    // New bytes may have been encrypted with a different password, so the
    // previously cached unlocked vault is no longer valid. Force re-unlock.
    // Pending generated passwords stay: they aren't tied to the old bytes.
    await endSession();
  }
}

export async function saveCachedVault(v: Vault, key: VaultKey): Promise<void> {
  const settings = await getSettings();
  const expiresAt = Date.now() + settings.autoLockMinutes * 60_000;
  const payload: CachedVault = {
    vault: v,
    key: bytesToBase64(key.key),
    salt: bytesToBase64(key.salt),
    sid: randomId(),
    expiresAt,
  };
  await browser.storage.session.set({ [SESSION_VAULT_KEY]: payload });
}

function randomId(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * End the session: remove it, its sliding-expiry record and the popup's UI
 * snapshot. Pending generated passwords are kept, so a sign-up save that
 * found the session gone can be retried after unlocking. Used when new vault
 * bytes arrive (a pull, VAULT_BYTES_SET) and when the session key no longer
 * opens the pulled vault.
 */
async function endSession(): Promise<void> {
  await browser.storage.session.remove(SESSION_VAULT_KEY);
  await browser.storage.session.remove(SESSION_TOUCH_KEY);
  await browser.storage.session.remove(POPUP_UI_KEY);
}

/**
 * Lock: end the session and also drop unsaved generated passwords. Used by
 * the Lock button, idle auto-lock and a dropped older-shape session.
 */
export async function dropSession(): Promise<void> {
  await endSession();
  await clearPendingCredentials();
}

/**
 * The stored session if it is live, else null. Drops (locks) an expired
 * session and one in an older shape: one that held the plaintext primary
 * password, or has no key/sid, so a password cached by an older version
 * never lingers.
 */
async function readLiveSession(): Promise<CachedVault | null> {
  const result = await browser.storage.session.get(SESSION_VAULT_KEY);
  const cached = result[SESSION_VAULT_KEY] as (CachedVault & { primaryPassword?: unknown }) | undefined;
  if (!cached) return null;
  const legacy =
    "primaryPassword" in cached ||
    typeof cached.key !== "string" ||
    typeof cached.salt !== "string" ||
    typeof cached.sid !== "string";
  const touch = (await browser.storage.session.get(SESSION_TOUCH_KEY))[SESSION_TOUCH_KEY] as SessionTouch | undefined;
  const expiresAt = !legacy && touch?.sid === cached.sid ? Math.max(cached.expiresAt, touch.expiresAt) : cached.expiresAt;
  if (legacy || !(Date.now() < expiresAt)) {
    await dropSession();
    return null;
  }
  return cached;
}

/** The unlocked session, or null when locked (see readLiveSession). */
export async function readSession(): Promise<Session | null> {
  const cached = await readLiveSession();
  if (!cached) return null;
  return { vault: cached.vault, key: { key: base64ToBytes(cached.key), salt: base64ToBytes(cached.salt) } };
}

/**
 * Unlock: derive the key from the password and the vault's salt (the one KDF
 * run of a session), decrypt, and start the session. Throws on a wrong
 * password (DecryptError, code WRONG_PASSWORD).
 */
export async function unlockVault(bytes: Uint8Array, primaryPassword: string): Promise<Vault> {
  const { vault, key } = await unlockStore(bytes, primaryPassword);
  await saveCachedVault(vault, key);
  return vault;
}

export function bytesToBase64(data: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < data.length; i++) bin += String.fromCharCode(data[i]);
  return btoa(bin);
}

export function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

/**
 * Sliding-expiry bump on a genuine user interaction, so an actively-used vault
 * doesn't lock mid-task. It checks the session like readSession (an expired
 * or older-shape one is dropped, never extended) and then writes only a
 * SessionTouch for that session's sid, never the session itself.
 */
export async function touchSession(): Promise<void> {
  const minutes = (await getSettings()).autoLockMinutes;
  const cached = await readLiveSession();
  if (!cached) return;
  const touch: SessionTouch = { sid: cached.sid, expiresAt: Date.now() + minutes * 60_000 };
  await browser.storage.session.set({ [SESSION_TOUCH_KEY]: touch });
}

// ---------- cross-context write lock ----------

/**
 * Run `fn` while holding the vault write lock. Web Locks are shared by every
 * extension context of the same origin (popup, background, options), so a
 * popup save and a background sign-up save are serialized end to end.
 */
export async function withVaultLock<T>(fn: () => Promise<T>): Promise<T> {
  if (!navigator.locks) return fn();
  return navigator.locks.request(VAULT_LOCK_NAME, fn) as Promise<T>;
}

// ---------- persist / push / pull ----------

/** Encrypt under the session key (same salt, fresh nonce, no KDF) and store locally. */
export async function persistVault(vault: Vault, key: VaultKey): Promise<Result> {
  try {
    const bytes = await saveStoreWithKey(vault, key);
    await setVaultBytesB64(bytesToBase64(bytes), true);
    await saveCachedVault(vault, key);
    return { ok: true };
  } catch (err) {
    return { ok: false, error: (err as Error).message };
  }
}

export async function pushToS3(): Promise<Result> {
  const cfg = await loadConfig();
  if (!cfg) return { ok: false, error: "No config saved." };
  if (!cfg.s3_bucket || !cfg.s3_key || !cfg.aws_access_key_id || !cfg.aws_secret_access_key) {
    return { ok: false, error: "Incomplete S3 configuration." };
  }
  const b64 = await getVaultBytesB64();
  if (!b64) return { ok: false, error: "No vault data to push." };
  try {
    await s3Upload(
      {
        endpoint: cfg.s3_endpoint || undefined,
        region: cfg.s3_region || "us-east-1",
        bucket: cfg.s3_bucket,
        key: cfg.s3_key,
        accessKeyId: cfg.aws_access_key_id,
        secretAccessKey: cfg.aws_secret_access_key,
      },
      base64ToBytes(b64),
    );
    return { ok: true };
  } catch (err) {
    return { ok: false, error: (err as Error).message };
  }
}

/**
 * Download the vault from S3 into storage.local. This ends the session
 * (endSession; pending generated passwords stay) unless `keepSession`: only
 * pullAndDecrypt keeps it, because it replaces it right away or ends it itself.
 */
export async function pullFromS3(keepSession = false): Promise<Result> {
  const cfg = await loadConfig();
  if (!cfg) return { ok: false, error: "No config saved." };
  if (!cfg.s3_bucket || !cfg.s3_key || !cfg.aws_access_key_id || !cfg.aws_secret_access_key) {
    return { ok: false, error: "Incomplete S3 configuration." };
  }
  try {
    const data = await s3Download({
      endpoint: cfg.s3_endpoint || undefined,
      region: cfg.s3_region || "us-east-1",
      bucket: cfg.s3_bucket,
      key: cfg.s3_key,
      accessKeyId: cfg.aws_access_key_id,
      secretAccessKey: cfg.aws_secret_access_key,
    });
    await setVaultBytesB64(bytesToBase64(data), keepSession);
    return { ok: true };
  } catch (err) {
    return { ok: false, error: (err as Error).message };
  }
}

/**
 * Pull the latest vault from S3 and decrypt it with the session key (no KDF),
 * as the first step of a save. Returns the key to persist with.
 *
 * A successful pull replaces the session's vault in place; when the key
 * can't open the pulled blob the session ends (endSession: pending generated
 * passwords stay for a retry). If the remote blob has another salt
 * (a password change, or a save by an older LocalPass, which re-salts every
 * time) the key can't open it: the vault stays locked and the user unlocks
 * again with the password, which derives the key for the new salt.
 *
 * `locked: true` marks every failure that leaves no session (expired, locked,
 * or a key that no longer opens the S3 vault): the caller should show the
 * Locked screen, and the popup keeps its draft so the save can be retried
 * after unlocking (in memory only). Any other error (e.g. a blob that decrypts
 * but doesn't parse) keeps the session and is returned without `locked`.
 */
export async function pullAndDecrypt(): Promise<
  { ok: true; vault: Vault; key: VaultKey } | { ok: false; error: string; locked?: true }
> {
  const session = await readSession();
  if (!session) return { ok: false, error: "Vault is locked.", locked: true };
  const { key } = session;
  const pullRes = await pullFromS3(true);
  if (!pullRes.ok) return { ok: false, error: pullRes.error };
  const b64 = await getVaultBytesB64();
  if (!b64) return { ok: false, error: "No vault data after refresh." };
  try {
    const fresh = await loadStoreWithKey(base64ToBytes(b64), key);
    await saveCachedVault(fresh, key);
    return { ok: true, vault: fresh, key };
  } catch (err) {
    // Only a key that can't open the pulled bytes ends the session; any other
    // error leaves it as it is, so the caller never shows Unlocked without one.
    if (err instanceof SaltMismatchError) {
      await endSession();
      return {
        ok: false,
        locked: true,
        error:
          "The vault on S3 was re-encrypted elsewhere (new password, or an older LocalPass). Unlock again with your primary password.",
      };
    }
    const msg = (err as Error).message;
    if ((err instanceof DecryptError && err.code === "WRONG_PASSWORD") || /wrong primary password|WRONG_PASSWORD/i.test(msg)) {
      await endSession();
      return {
        ok: false,
        locked: true,
        error: "The vault on S3 no longer opens with this session's key. Unlock again with your primary password.",
      };
    }
    return { ok: false, error: msg };
  }
}

// ---------- pending generated credentials ----------
//
// A password the user accepted from the in-page generator but hasn't saved to
// the vault yet (the sign-up form wasn't submitted, or submit detection missed
// it). Keyed by origin, kept in in-memory session storage only (never
// storage.local), and dropped by Lock and idle auto-lock (not when a pull or
// new vault bytes end the session, so a failed save can be retried).

export const PENDING_CREDENTIALS_KEY = "localpass:pending_credentials";

export interface PendingCredential {
  origin: string;
  username: string;
  password: string;
  createdAt: number;
}

export type PendingCredentials = Record<string, PendingCredential>;

/**
 * Outcome of saving a generated credential; `synced: false` means saved
 * locally only. `locked: true` means the save found no session or ended it
 * (see pullAndDecrypt): the caller should show the Locked screen.
 */
export type SaveCredentialResult =
  | { ok: true; key: string; synced: true }
  | { ok: true; key: string; synced: false; error: string }
  | { ok: false; error: string; locked?: true };

export async function loadPendingCredentials(): Promise<PendingCredentials> {
  const result = await browser.storage.session.get(PENDING_CREDENTIALS_KEY);
  return (result[PENDING_CREDENTIALS_KEY] as PendingCredentials | undefined) ?? {};
}

export async function clearPendingCredentials(): Promise<void> {
  await browser.storage.session.remove(PENDING_CREDENTIALS_KEY);
}
