/**
 * Session key instead of session password: unlock derives the key once, saves
 * reuse it (and the vault's salt) without running Argon2id, the session never
 * holds the primary password, and every lock path wipes the key.
 */
import { beforeEach, describe, expect, it, vi } from "vitest";

// Count KDF runs (core's vault-key.js calls the exported deriveKey).
vi.mock("@localpass/core/dist/crypto.js", async (importOriginal) => {
  const mod = await importOriginal<typeof import("@localpass/core/dist/crypto.js")>();
  return { ...mod, deriveKey: vi.fn(mod.deriveKey) };
});
// S3 is an in-memory object.
let remote: Uint8Array | null = null;
const uploads: Uint8Array[] = [];
vi.mock("@localpass/core/dist/s3.js", () => ({
  s3Download: vi.fn(async () => {
    if (!remote) throw new Error("NoSuchKey");
    return remote;
  }),
  s3Upload: vi.fn(async (_cfg: unknown, data: Uint8Array) => {
    remote = data;
    uploads.push(data);
  }),
}));

import { deriveKey, encrypt } from "@localpass/core/dist/crypto.js";
import { loadStore, saveStore } from "@localpass/core/dist/store.js";
import { encryptWithKey, saltOf } from "@localpass/core/dist/vault-key.js";
import { addEntry } from "@localpass/core/dist/vault.js";
import type { Vault } from "@localpass/core";
import {
  applyDraft,
  clearCachedVault,
  draftChangeHandler,
  draftToEntry,
  loadCachedVault,
  loadPopupUI,
  newDraft,
  pendingSaveOutcome,
  refreshForSave,
  savePopupUI,
  snapshotFor,
  type EditDraft,
} from "../popup/lib";
import { isUnlocked } from "../background/signup";
import { getPending, saveFromSubmit, savePending, setPending } from "../background/signup";
import {
  CONFIG_KEY,
  PENDING_CREDENTIALS_KEY,
  POPUP_UI_KEY,
  SESSION_TOUCH_KEY,
  SESSION_VAULT_KEY,
  VAULT_KEY,
  base64ToBytes,
  bytesToBase64,
  persistVault,
  pullAndDecrypt,
  pullFromS3,
  pushToS3,
  readSession,
  setVaultBytesB64,
  touchSession,
  unlockVault,
} from "./vault-store";

const kdf = vi.mocked(deriveKey);
const PW = "correct horse battery staple";
const T = 120_000; // real Argon2id

// ---------- fake browser.storage ----------

type Store = Record<string, unknown>;
const local: Store = {};
const session: Store = {};

/** Runs once inside the next storage.local.get (to interleave a concurrent action). */
let duringLocalGet: (() => Promise<void>) | null = null;

function area(data: Store) {
  return {
    async get(key: string) {
      if (data === local && duringLocalGet) {
        const hook = duringLocalGet;
        duringLocalGet = null;
        await hook();
      }
      // structuredClone mimics the serialization between extension contexts.
      return key in data ? { [key]: structuredClone(data[key]) } : {};
    },
    async set(items: Store) {
      for (const [k, v] of Object.entries(items)) data[k] = structuredClone(v);
    },
    async remove(key: string) {
      delete data[key];
    },
  };
}

// The popup's VAULT_TOUCH goes to the background's handler (touchSession).
let lastMessage: Promise<unknown> = Promise.resolve();
const runtime = {
  sendMessage: vi.fn((msg: { type: string }) => {
    lastMessage = msg.type === "VAULT_TOUCH" ? touchSession().then(() => true) : Promise.resolve(null);
    return lastMessage;
  }),
};
vi.stubGlobal("browser", { storage: { local: area(local), session: area(session) }, runtime });

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

function sampleVault(): Vault {
  const now = "2026-12-15T10:00:00.000Z";
  return { version: 1, entries: { github: { metadata: { password: "s3cret" }, created_at: now, updated_at: now } } };
}

/** A vault on S3 and in storage.local, as after a pull. */
async function seed(password = PW): Promise<Uint8Array> {
  const bytes = await saveStore(sampleVault(), password);
  remote = bytes;
  local[VAULT_KEY] = bytesToBase64(bytes);
  return bytes;
}

/** The popup's save: pull → mutate → persist → push. */
async function popupSave(mutate: (v: Vault) => void) {
  const refreshed = await pullAndDecrypt();
  if (!refreshed.ok) return refreshed;
  mutate(refreshed.vault);
  const persisted = await persistVault(refreshed.vault, refreshed.key, refreshed.sid);
  if (!persisted.ok) return persisted;
  return pushToS3();
}

beforeEach(() => {
  for (const k of Object.keys(local)) delete local[k];
  for (const k of Object.keys(session)) delete session[k];
  local[CONFIG_KEY] = {
    s3_bucket: "b",
    s3_key: "k",
    aws_access_key_id: "id",
    aws_secret_access_key: "secret",
    s3_region: "us-east-1",
  };
  remote = null;
  uploads.length = 0;
  duringLocalGet = null;
  kdf.mockClear();
  vi.restoreAllMocks();
});

describe("unlock", () => {
  it("keeps the derived key and salt in the session, never the password", async () => {
    const bytes = await seed();
    const vault = await unlockVault(bytes, PW);
    expect(kdf).toHaveBeenCalledTimes(1);
    expect(vault.entries.github.metadata.password).toBe("s3cret");

    const cached = session[SESSION_VAULT_KEY] as Record<string, unknown>;
    expect(Object.keys(cached).sort()).toEqual(["expiresAt", "key", "salt", "sid", "vault"]);
    expect(base64ToBytes(cached.key as string)).toHaveLength(32);
    expect(cached.salt).toBe(bytesToBase64(saltOf(bytes)));
    expect(JSON.stringify(session)).not.toContain(PW);
  }, T);

  it("rejects a wrong password without starting a session", async () => {
    const bytes = await seed();
    await expect(unlockVault(bytes, "nope")).rejects.toMatchObject({ code: "WRONG_PASSWORD" });
    expect(session[SESSION_VAULT_KEY]).toBeUndefined();
  }, T);
});

describe("saves with a cached key", () => {
  it("run no key derivation and keep the vault's salt", async () => {
    const original = await seed();
    await unlockVault(original, PW);
    kdf.mockClear();

    const now = new Date().toISOString();
    expect(await popupSave((v) => addEntry(v, "gitlab", { metadata: { password: "x" }, created_at: now, updated_at: now }))).toEqual({ ok: true });
    expect(await popupSave((v) => delete v.entries.github)).toEqual({ ok: true });
    expect(kdf).not.toHaveBeenCalled();

    expect(uploads).toHaveLength(2);
    for (const u of uploads) expect(hex(saltOf(u))).toBe(hex(saltOf(original)));
    expect(hex(uploads[0].subarray(16, 28))).not.toBe(hex(uploads[1].subarray(16, 28)));

    // The uploaded file still opens with the password from scratch (as the
    // CLI and older extensions read it).
    const fromScratch = await loadStore(remote!, PW);
    expect(Object.keys(fromScratch.entries)).toEqual(["gitlab"]);
    // And the session follows the saved vault.
    expect(Object.keys((await readSession())!.vault.entries)).toEqual(["gitlab"]);
  }, T);

  it("covers the background's sign-up save too", async () => {
    await unlockVault(await seed(), PW);
    kdf.mockClear();
    await setPending("https://example.com", "alice", "generated-pw");
    const res = await saveFromSubmit("https://example.com", "alice", "generated-pw");
    expect(res).toEqual({ ok: true, key: "example.com", synced: true });
    expect(kdf).not.toHaveBeenCalled();
    expect((await loadStore(remote!, PW)).entries["example.com"].metadata.password).toBe("generated-pw");
  }, T);
});

describe("locking wipes the key", () => {
  it("Lock button", async () => {
    await unlockVault(await seed(), PW);
    await setPending("https://example.com", "alice", "generated-pw");
    await clearCachedVault();
    expect(session[SESSION_VAULT_KEY]).toBeUndefined();
    expect(session[PENDING_CREDENTIALS_KEY]).toBeUndefined();
    expect(await readSession()).toBeNull();
    expect(await pullAndDecrypt()).toEqual({ ok: false, error: "Vault is locked.", locked: true });
  }, T);

  it("idle auto-lock", async () => {
    await unlockVault(await seed(), PW);
    (session[SESSION_VAULT_KEY] as { expiresAt: number }).expiresAt = Date.now() - 1;
    expect(await loadCachedVault()).toBeNull();
    expect(session[SESSION_VAULT_KEY]).toBeUndefined();
  }, T);

  it("drops a session left by an older version that held the password", async () => {
    session[SESSION_VAULT_KEY] = { vault: sampleVault(), primaryPassword: PW, expiresAt: Date.now() + 60_000 };
    expect(await readSession()).toBeNull();
    expect(session[SESSION_VAULT_KEY]).toBeUndefined();
  });

  it("a touch drops a session left by an older version instead of extending it", async () => {
    session[SESSION_VAULT_KEY] = { vault: sampleVault(), primaryPassword: PW, expiresAt: Date.now() + 60_000 };
    await touchSession();
    expect(session[SESSION_VAULT_KEY]).toBeUndefined();
    expect(session[SESSION_TOUCH_KEY]).toBeUndefined();
  });

  it("an expiry seen by the background also wipes the popup snapshot and pending passwords", async () => {
    await unlockVault(await seed(), PW);
    await snapshot(draft());
    await setPending("https://example.com", "alice", "generated-pw");
    (session[SESSION_VAULT_KEY] as { expiresAt: number }).expiresAt = Date.now() - 1;
    expect(await isUnlocked()).toBe(false); // background path (readCachedVault/isUnlocked)
    expect(session[POPUP_UI_KEY]).toBeUndefined();
    expect(session[PENDING_CREDENTIALS_KEY]).toBeUndefined();
  }, T);

  it("a pull wipes the session and the popup snapshot but keeps pending passwords", async () => {
    await unlockVault(await seed(), PW);
    await snapshot(draft());
    await setPending("https://example.com", "alice", "generated-pw");
    expect(await pullFromS3()).toEqual({ ok: true });
    expect(session[SESSION_VAULT_KEY]).toBeUndefined();
    expect(session[POPUP_UI_KEY]).toBeUndefined();
    expect(await getPending("https://example.com")).toMatchObject({ password: "generated-pw" });
  }, T);

  it("VAULT_BYTES_SET (options page) ends the session but keeps pending passwords", async () => {
    await unlockVault(await seed(), PW);
    const bytes = local[VAULT_KEY] as string;
    await setPending("https://example.com", "alice", "generated-pw");
    await snapshot(draft());
    await setVaultBytesB64(bytes); // the background's VAULT_BYTES_SET handler, keepSession false
    expect(session[SESSION_VAULT_KEY]).toBeUndefined();
    expect(session[SESSION_TOUCH_KEY]).toBeUndefined();
    expect(session[POPUP_UI_KEY]).toBeUndefined();
    expect(await getPending("https://example.com")).toMatchObject({ password: "generated-pw" });
  }, T);
});

describe("touch", () => {
  it("a Lock while the touch is in flight stays locked (no session is re-created)", async () => {
    await unlockVault(await seed(), PW);
    duringLocalGet = () => clearCachedVault(); // Lock while touch reads the settings
    await touchSession();
    expect(session[SESSION_VAULT_KEY]).toBeUndefined();
    expect(await readSession()).toBeNull();
  }, T);

  it("never writes the session, so a save in flight isn't overwritten with the older vault", async () => {
    await unlockVault(await seed(), PW);
    const now = new Date().toISOString();
    duringLocalGet = async () => {
      expect(await popupSave((v) => addEntry(v, "gitlab", { metadata: {}, created_at: now, updated_at: now }))).toEqual({ ok: true });
    };
    await touchSession();
    expect(Object.keys((await readSession())!.vault.entries).sort()).toEqual(["github", "gitlab"]);
  }, T);

  it("a touch for an earlier session doesn't extend the next one", async () => {
    const t0 = Date.now();
    clockAt(t0);
    await unlockVault(await seed(), PW);
    clockAt(t0 + 4 * 60_000);
    await touchSession();
    const stale = session[SESSION_TOUCH_KEY];
    await clearCachedVault();
    clockAt(t0);
    await unlockVault(base64ToBytes(local[VAULT_KEY] as string), PW);
    session[SESSION_TOUCH_KEY] = stale; // as if the touch landed after the Lock
    clockAt(t0 + 6 * 60_000);
    expect(await readSession()).toBeNull();
  }, T);
});

describe("vault re-encrypted elsewhere", () => {
  it("locks on a new salt (password change), then works again after unlocking with the new password", async () => {
    await unlockVault(await seed(), PW);
    // Another client changed the password: new salt.
    remote = await encrypt(new TextEncoder().encode(JSON.stringify(sampleVault())), "new password");
    kdf.mockClear();

    const res = await popupSave(() => {});
    expect(res.ok).toBe(false);
    expect(!res.ok && res.error).toMatch(/re-encrypted elsewhere.*Unlock again/);
    expect(kdf).not.toHaveBeenCalled(); // no blind re-derive: the password isn't there
    expect(await readSession()).toBeNull();
    expect(uploads).toHaveLength(0);

    const newBytes = base64ToBytes(local[VAULT_KEY] as string);
    await unlockVault(newBytes, "new password");
    kdf.mockClear();
    expect(await popupSave(() => {})).toEqual({ ok: true });
    expect(kdf).not.toHaveBeenCalled();
    expect(hex(saltOf(remote!))).toBe(hex(saltOf(newBytes)));
  }, T);
});

// ---------- the popup's save when the session is gone ----------
//
// The popup (index.tsx) runs: refreshForSave(); on `locked` it shows the
// Locked screen and keeps editDraft in component state only (never in
// storage); after unlock the draft is still there and Save runs again.

function draft(): EditDraft {
  return { ...newDraft(), key: "gitlab", password: "new-secret" };
}

/** The popup's saveDraft after the refresh step. */
async function saveDraftAfterRefresh(d: EditDraft) {
  const refreshed = await refreshForSave();
  if (!refreshed.ok) return refreshed;
  const conflict = applyDraft(refreshed.vault, d, draftToEntry(d, d.createdAt));
  if (conflict) return { ok: false as const, error: conflict };
  const persisted = await persistVault(refreshed.vault, refreshed.key, refreshed.sid);
  if (!persisted.ok) return persisted;
  return pushToS3();
}

/** What the popup's snapshot effect writes. */
function snapshot(d: EditDraft | null, lockedPassword = "") {
  return savePopupUI({ searchQuery: "", selectedKey: null, editDraft: d, nextCustomId: 1, lockedPassword });
}

function clockAt(t: number) {
  vi.spyOn(Date, "now").mockReturnValue(t);
}

describe("a save that finds the vault locked keeps the draft", () => {
  it("salt changed elsewhere: locked result, draft kept, save works after unlocking again", async () => {
    await unlockVault(await seed(), PW);
    const d = draft();
    await snapshot(d);
    await setPending("https://example.com", "alice", "generated-pw");
    // An older LocalPass saved: same password, new salt.
    remote = await saveStore(sampleVault(), PW);
    const newSalt = hex(saltOf(remote));

    const res = await saveDraftAfterRefresh(d);
    expect(res).toMatchObject({ ok: false, locked: true });
    expect(!res.ok && res.error).toMatch(/re-encrypted elsewhere/);
    expect(await readSession()).toBeNull();
    expect(uploads).toHaveLength(0);

    // The popup snapshot is gone; pending generated passwords stay for a retry.
    expect(await loadPopupUI()).toBeNull();
    expect(await getPending("https://example.com")).toMatchObject({ password: "generated-pw" });
    // Locked screen: the draft stays in component state; the snapshot effect
    // writes only the typed unlock password, never the draft.
    await savePopupUI(
      snapshotFor("locked", { searchQuery: "q", selectedKey: "gitlab", editDraft: d, lockedPassword: "typed" }),
    );
    const locked = await loadPopupUI();
    expect(locked).toMatchObject({ editDraft: null, selectedKey: null, lockedPassword: "typed" });
    expect(JSON.stringify(session)).not.toContain("new-secret");

    // Unlock (derives the key for the new salt), then Save again.
    await unlockVault(base64ToBytes(local[VAULT_KEY] as string), PW);
    expect(await saveDraftAfterRefresh(d)).toEqual({ ok: true });
    const saved = await loadStore(remote!, PW);
    expect(Object.keys(saved.entries).sort()).toEqual(["github", "gitlab"]);
    expect(saved.entries.gitlab.metadata.password).toBe("new-secret");
    expect(hex(saltOf(remote!))).toBe(newSalt);
  }, T);

  it("session expired mid-edit: locked result, snapshot wiped, draft kept, save works after unlocking", async () => {
    const t0 = Date.now();
    clockAt(t0);
    await unlockVault(await seed(), PW);
    const d = draft();
    await snapshot(d);

    clockAt(t0 + 6 * 60_000); // past the 5-minute auto-lock, no input in between
    const res = await saveDraftAfterRefresh(d);
    expect(res).toEqual({ ok: false, error: "Vault is locked.", locked: true });
    expect(session[SESSION_VAULT_KEY]).toBeUndefined();
    expect(await loadPopupUI()).toBeNull(); // clearPopupUI ran, as in loadCachedVault
    expect(uploads).toHaveLength(0);

    await unlockVault(base64ToBytes(local[VAULT_KEY] as string), PW);
    expect(await saveDraftAfterRefresh(d)).toEqual({ ok: true });
    expect((await loadStore(remote!, PW)).entries.gitlab.metadata.password).toBe("new-secret");
  }, T);

  it("typing in the edit form extends the session", async () => {
    const t0 = Date.now();
    clockAt(t0);
    await unlockVault(await seed(), PW);
    const d = draft();

    clockAt(t0 + 4 * 60_000);
    const set = vi.fn();
    draftChangeHandler(set)({ ...d, notes: "typing" });
    await lastMessage;
    expect(set).toHaveBeenCalledWith({ ...d, notes: "typing" });
    expect(runtime.sendMessage).toHaveBeenCalledWith({ type: "VAULT_TOUCH", payload: undefined });
    expect(session[SESSION_TOUCH_KEY]).toMatchObject({ expiresAt: t0 + 9 * 60_000 });
    expect((session[SESSION_VAULT_KEY] as { expiresAt: number }).expiresAt).toBe(t0 + 5 * 60_000); // untouched

    clockAt(t0 + 8 * 60_000); // past the original expiry, within the extended one
    expect(await saveDraftAfterRefresh(d)).toEqual({ ok: true });
  }, T);
});

describe("a sign-up save that finds the key can't open the S3 vault", () => {
  it("keeps the pending credential and succeeds after unlocking again (salt mismatch)", async () => {
    await unlockVault(await seed(), PW);
    const origin = "https://example.com";
    await setPending(origin, "alice", "generated-pw");
    remote = await saveStore(sampleVault(), PW); // re-salted elsewhere

    const res = await saveFromSubmit(origin, "alice", "generated-pw");
    expect(res.ok).toBe(false);
    expect("error" in res && res.error).toMatch(/re-encrypted elsewhere/);
    expect(await readSession()).toBeNull();
    expect(await getPending(origin)).toMatchObject({ username: "alice", password: "generated-pw" });
    expect(uploads).toHaveLength(0);

    await unlockVault(base64ToBytes(local[VAULT_KEY] as string), PW);
    expect(await savePending(origin)).toEqual({ ok: true, key: "example.com", synced: true });
    expect((await loadStore(remote!, PW)).entries["example.com"].metadata.password).toBe("generated-pw");
    expect(await getPending(origin)).toBeNull();
  }, T);

  it("keeps the pending credential on a key that no longer opens the vault (same salt)", async () => {
    const bytes = await seed();
    await unlockVault(bytes, PW);
    const origin = "https://example.com";
    await setPending(origin, "alice", "generated-pw");
    // Same salt, different key: the GCM tag check fails (WRONG_PASSWORD).
    const other = await deriveKey("another password", saltOf(bytes));
    remote = await encryptWithKey(new TextEncoder().encode(JSON.stringify(sampleVault())), { key: other, salt: saltOf(bytes) });

    const res = await saveFromSubmit(origin, "alice", "generated-pw");
    expect("error" in res && res.error).toMatch(/no longer opens/);
    expect(await readSession()).toBeNull();
    expect(await getPending(origin)).toMatchObject({ password: "generated-pw" });
  }, T);
});

describe("a pull that fails for another reason", () => {
  it("a parse error neither drops the session nor leaves a draft snapshot without one", async () => {
    await unlockVault(await seed(), PW);
    const d = draft();
    await snapshot(d);
    await setPending("https://example.com", "alice", "generated-pw");
    const { key } = (await readSession())!;
    // Opens with the session key but isn't JSON.
    remote = await encryptWithKey(new TextEncoder().encode("not json {"), key);

    const res = await saveDraftAfterRefresh(d);
    expect(res.ok).toBe(false);
    expect(res).not.toHaveProperty("locked"); // the popup stays Unlocked…
    expect(await readSession()).not.toBeNull(); // …and the session is still there
    expect(session[PENDING_CREDENTIALS_KEY]).toBeDefined();
    expect(uploads).toHaveLength(0);
    // The snapshot is unchanged and lives beside its session (never alone).
    expect((await loadPopupUI())?.editDraft).toEqual(d);
    expect(session[SESSION_VAULT_KEY]).toBeDefined();
  }, T);
});

describe("the pending-credential banner's Save when the key can't open the S3 vault", () => {
  it("reports locked, so the popup shows Locked; the pending credential stays and saves after unlocking", async () => {
    await unlockVault(await seed(), PW);
    const origin = "https://example.com";
    await setPending(origin, "alice", "generated-pw");
    remote = await saveStore(sampleVault(), PW); // re-salted elsewhere

    // What the popup's savePendingCredential does.
    const res = await savePending(origin);
    expect(res).toMatchObject({ ok: false, locked: true });
    expect(!res.ok && res.error).toMatch(/re-encrypted elsewhere/);
    const cached = await loadCachedVault();
    expect(cached).toBeNull();
    expect(pendingSaveOutcome(res, cached !== null)).toMatchObject({ locked: true, phase: "error" });
    expect(await getPending(origin)).toMatchObject({ password: "generated-pw" });
    expect(uploads).toHaveLength(0);

    // The snapshot effect still fires once with the old Unlocked state: nothing is written.
    const d = draft();
    expect(await snapshot(d)).toBe(false);
    expect(session[POPUP_UI_KEY]).toBeUndefined();
    expect(JSON.stringify(session)).not.toContain("new-secret");

    await unlockVault(base64ToBytes(local[VAULT_KEY] as string), PW);
    const again = await savePending(origin);
    expect(again).toEqual({ ok: true, key: "example.com", synced: true });
    expect(pendingSaveOutcome(again, (await loadCachedVault()) !== null)).toEqual({
      locked: false,
      phase: "success",
      message: 'Saved as "example.com"',
    });
  }, T);

  it("a wrong key (same salt) reports locked too", async () => {
    const bytes = await seed();
    await unlockVault(bytes, PW);
    const origin = "https://example.com";
    await setPending(origin, "alice", "generated-pw");
    const other = await deriveKey("another password", saltOf(bytes));
    remote = await encryptWithKey(new TextEncoder().encode(JSON.stringify(sampleVault())), { key: other, salt: saltOf(bytes) });

    const res = await savePending(origin);
    expect(res).toMatchObject({ ok: false, locked: true });
    expect(pendingSaveOutcome(res, (await loadCachedVault()) !== null).locked).toBe(true);
  }, T);

  it("any other failure keeps the popup Unlocked", () => {
    expect(pendingSaveOutcome({ ok: false, error: "Refresh failed: NoSuchKey" }, true)).toEqual({
      locked: false,
      phase: "error",
      message: "Refresh failed: NoSuchKey",
    });
    // Saved, but the session is gone afterwards: still Locked.
    expect(pendingSaveOutcome({ ok: true, key: "example.com", synced: true }, false)).toMatchObject({
      locked: true,
      phase: "error",
    });
  });
});

describe("the popup snapshot is never written without a session", () => {
  it("a draft snapshot with no session isn't written and reports false", async () => {
    await seed();
    expect(await snapshot(draft())).toBe(false);
    expect(session[POPUP_UI_KEY]).toBeUndefined();
    // A selection or a search alone counts as unlocked state too.
    expect(
      await savePopupUI({ searchQuery: "", selectedKey: "github", editDraft: null, nextCustomId: 1, lockedPassword: "" }),
    ).toBe(false);
    expect(
      await savePopupUI({ searchQuery: "git", selectedKey: null, editDraft: null, nextCustomId: 1, lockedPassword: "" }),
    ).toBe(false);
    expect(session[POPUP_UI_KEY]).toBeUndefined();
  });

  it("a locked snapshot (the typed unlock password only) is still written", async () => {
    await seed();
    expect(await snapshot(null, "typed")).toBe(true);
    expect(await loadPopupUI()).toMatchObject({ editDraft: null, lockedPassword: "typed" });
  });

  it("new vault bytes from the options page end the session; the next draft snapshot isn't written", async () => {
    await unlockVault(await seed(), PW);
    const d = draft();
    expect(await snapshot(d)).toBe(true);
    await setVaultBytesB64(local[VAULT_KEY] as string); // VAULT_BYTES_SET
    expect(await loadPopupUI()).toBeNull();
    expect(await snapshot({ ...d, notes: "more typing" })).toBe(false);
    expect(session[POPUP_UI_KEY]).toBeUndefined();
  }, T);

  it("a session that ends during the write leaves no snapshot behind", async () => {
    await unlockVault(await seed(), PW);
    const set = browser.storage.session.set;
    // endSession runs right after the check, before the snapshot lands.
    vi.spyOn(browser.storage.session, "set").mockImplementationOnce(async (items) => {
      await setVaultBytesB64(local[VAULT_KEY] as string);
      return set(items);
    });
    expect(await snapshot(draft())).toBe(false);
    expect(session[POPUP_UI_KEY]).toBeUndefined();
  }, T);
});

describe("pending passwords kept after the session ended expire", () => {
  it("a pull ends the session; the kept password is aged out autoLockMinutes later", async () => {
    const t0 = Date.now();
    clockAt(t0);
    await unlockVault(await seed(), PW);
    await setPending("https://example.com", "alice", "generated-pw");
    // An active session outlives the 5-minute auto-lock; the record is kept.
    clockAt(t0 + 4 * 60_000);
    await touchSession();
    clockAt(t0 + 8 * 60_000);
    await touchSession();
    clockAt(t0 + 10 * 60_000);
    expect(await pullFromS3()).toEqual({ ok: true }); // "Refresh from S3"
    clockAt(t0 + 14 * 60_000);
    expect(await pullFromS3()).toEqual({ ok: true }); // another pull while locked doesn't extend it
    expect(await getPending("https://example.com")).toMatchObject({ password: "generated-pw" });
    clockAt(t0 + 15 * 60_000 + 1);
    expect(await readSession()).toBeNull(); // any session read with no session ages it out
    expect(session[PENDING_CREDENTIALS_KEY]).toBeUndefined();
    expect(await getPending("https://example.com")).toBeNull();
  }, T);

  it("a record accepted while locked expires too; a newer one stays", async () => {
    const t0 = Date.now();
    clockAt(t0);
    await setPending("https://old.example", "a", "pw-old");
    clockAt(t0 + 3 * 60_000);
    await setPending("https://new.example", "b", "pw-new");
    clockAt(t0 + 6 * 60_000);
    expect(await getPending("https://old.example")).toBeNull();
    expect(await getPending("https://new.example")).toMatchObject({ password: "pw-new" });
    expect(Object.keys(session[PENDING_CREDENTIALS_KEY] as object)).toEqual(["https://new.example"]);
  });
});

describe("a Lock during a save stays locked", () => {
  it("Lock while the save pulls from S3: no session is re-created and the save reports locked", async () => {
    await unlockVault(await seed(), PW);
    duringLocalGet = () => clearCachedVault(); // Lock while pullFromS3 reads the config
    const now = new Date().toISOString();
    const res = await popupSave((v) => addEntry(v, "gitlab", { metadata: {}, created_at: now, updated_at: now }));
    expect(res).toEqual({ ok: false, error: "Vault is locked.", locked: true });
    expect(session[SESSION_VAULT_KEY]).toBeUndefined();
    expect(await readSession()).toBeNull();
  }, T);

  it("Lock between the pull and the persist: the bytes are saved, the session isn't re-created", async () => {
    await unlockVault(await seed(), PW);
    const refreshed = await pullAndDecrypt();
    if (!refreshed.ok) throw new Error(refreshed.error);
    const now = new Date().toISOString();
    addEntry(refreshed.vault, "gitlab", { metadata: {}, created_at: now, updated_at: now });
    await clearCachedVault();
    expect(await persistVault(refreshed.vault, refreshed.key, refreshed.sid)).toEqual({ ok: true });
    expect(session[SESSION_VAULT_KEY]).toBeUndefined();
    expect(await readSession()).toBeNull();
    expect(Object.keys((await loadStore(base64ToBytes(local[VAULT_KEY] as string), PW)).entries).sort()).toEqual(["github", "gitlab"]);
  }, T);

  it("a save for an earlier session doesn't write over the next one", async () => {
    await unlockVault(await seed(), PW);
    const refreshed = await pullAndDecrypt();
    if (!refreshed.ok) throw new Error(refreshed.error);
    await clearCachedVault();
    await unlockVault(base64ToBytes(local[VAULT_KEY] as string), PW);
    const sid = (session[SESSION_VAULT_KEY] as { sid: string }).sid;
    refreshed.vault.entries = {};
    await persistVault(refreshed.vault, refreshed.key, refreshed.sid);
    expect((session[SESSION_VAULT_KEY] as { sid: string }).sid).toBe(sid);
    expect(Object.keys((await readSession())!.vault.entries)).toEqual(["github"]);
  }, T);
});
