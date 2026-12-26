import { encryptedOrigin, parseServerKeyPin } from "@bb/config/server-key-pin";
import { z } from "zod";
import {
  storedServerProfileSchema,
  type DirectServerProfile,
  type NewServerProfile,
  type ServerProfile,
  type ServerProfilePatch,
  type StoredServerProfile,
} from "./profile";
import {
  SECURE_STORAGE_MAX_VALUE_BYTES,
  utf8ByteLength,
  type SecureStorageLike,
} from "./secure-storage";

export const PROFILE_INDEX_STORAGE_KEY = "bb.profiles.index";
const PROFILE_STORAGE_KEY_PREFIX = "bb.profile.";
const SERVER_KEY_STORAGE_KEY_PREFIX = "bb.server-key.";

export function profileStorageKey(profileId: string): string {
  return `${PROFILE_STORAGE_KEY_PREFIX}${profileId}`;
}

export function serverKeyStorageKey(profileId: string): string {
  return `${SERVER_KEY_STORAGE_KEY_PREFIX}${profileId}`;
}

const profileIndexSchema = z.object({
  ids: z.array(z.string().min(1)),
  activeProfileId: z.string().min(1).nullable(),
});
type ProfileIndex = z.infer<typeof profileIndexSchema>;

export type ProfileStoreStatus = "idle" | "loading" | "ready";

export interface ProfileStoreState {
  status: ProfileStoreStatus;
  profiles: readonly ServerProfile[];
  activeProfileId: string | null;
  loadError: string | null;
}

export interface ProfileStore {
  load(): Promise<ProfileStoreState>;
  getSnapshot(): ProfileStoreState;
  subscribe(listener: () => void): () => void;
  listProfiles(): readonly ServerProfile[];
  addProfile(input: NewServerProfile): Promise<ServerProfile>;
  updateProfile(id: string, patch: ServerProfilePatch): Promise<ServerProfile>;
  followMovedServer(id: string, serverUrl: string): Promise<boolean>;
  removeProfile(id: string): Promise<void>;
  setActiveProfile(id: string | null): Promise<void>;
}

export interface CreateProfileStoreDeps {
  storage: SecureStorageLike;
  applyServerKeys: (profiles: readonly DirectServerProfile[]) => void;
  now?: () => number;
  generateId?: () => string;
}

function defaultGenerateId(): string {
  const bytes = new Uint8Array(12);
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function withoutUndefined<T extends object>(value: T): T {
  return Object.fromEntries(
    Object.entries(value).filter(([, v]) => v !== undefined),
  ) as T;
}

function toStoredProfile(profile: ServerProfile): StoredServerProfile {
  if (profile.mode === "connect")
    return storedServerProfileSchema.parse(profile);
  const { serverKey: _, ...stored } = profile;
  return storedServerProfileSchema.parse(stored);
}

function serializeProfile(profile: StoredServerProfile): string {
  const json = JSON.stringify(profile);
  const bytes = utf8ByteLength(json);
  if (bytes > SECURE_STORAGE_MAX_VALUE_BYTES) {
    throw new Error(
      `Profile "${profile.label}" is too large to store securely (${bytes} bytes > ${SECURE_STORAGE_MAX_VALUE_BYTES}).`,
    );
  }
  return json;
}

function parseIndex(raw: string | null): ProfileIndex {
  if (raw === null) return { ids: [], activeProfileId: null };
  try {
    const parsed = profileIndexSchema.safeParse(JSON.parse(raw));
    if (parsed.success) return parsed.data;
  } catch {}
  return { ids: [], activeProfileId: null };
}

function upgradeStoredProfile(value: unknown): unknown {
  if (
    typeof value === "object" &&
    value !== null &&
    "mode" in value &&
    value.mode === "direct" &&
    !("access" in value)
  ) {
    return { ...value, access: null };
  }
  return value;
}

function parseProfile(raw: string | null): StoredServerProfile | null {
  if (raw === null) return null;
  try {
    const parsed = storedServerProfileSchema.safeParse(
      upgradeStoredProfile(JSON.parse(raw)),
    );
    return parsed.success ? parsed.data : null;
  } catch {
    return null;
  }
}

function activeLast(state: ProfileStoreState): DirectServerProfile[] {
  const direct = state.profiles.filter((profile) => profile.mode === "direct");
  const isActive = ({ id }: DirectServerProfile) =>
    id === state.activeProfileId;
  return [
    ...direct.filter((profile) => !isActive(profile)),
    ...direct.filter(isActive),
  ];
}

export function createProfileStore(deps: CreateProfileStoreDeps): ProfileStore {
  const { storage } = deps;
  const now = deps.now ?? Date.now;
  const generateId = deps.generateId ?? defaultGenerateId;
  const listeners = new Set<() => void>();
  let state: ProfileStoreState = {
    status: "idle",
    profiles: [],
    activeProfileId: null,
    loadError: null,
  };
  let loadPromise: Promise<ProfileStoreState> | null = null;
  let mutationChain: Promise<unknown> = Promise.resolve();

  function setState(next: ProfileStoreState): void {
    state = next;
    deps.applyServerKeys(activeLast(next));
    for (const listener of listeners) listener();
  }

  async function readProfile(id: string): Promise<ServerProfile | null> {
    const stored = parseProfile(await storage.getItem(profileStorageKey(id)));
    if (stored === null || stored.id !== id) return null;
    if (stored.mode === "connect") return stored;
    const raw = await storage.getItem(serverKeyStorageKey(id));
    if (raw === null) return { ...stored, serverKey: null };
    const serverKey = parseServerKeyPin(raw);
    return serverKey === null
      ? null
      : { ...stored, serverKey, serverUrl: encryptedOrigin(stored.serverUrl) };
  }

  async function writeProfile(profile: ServerProfile): Promise<void> {
    const json = serializeProfile(toStoredProfile(profile));
    const serverKey = profile.mode === "direct" ? profile.serverKey : null;
    if (serverKey !== null) {
      if (parseServerKeyPin(serverKey) === null) {
        throw new Error("The server key is not valid.");
      }
      await storage.setItem(serverKeyStorageKey(profile.id), serverKey);
    }
    await storage.setItem(profileStorageKey(profile.id), json);
    if (serverKey === null) {
      await storage.deleteItem(serverKeyStorageKey(profile.id));
    }
  }

  async function writeIndex(index: ProfileIndex): Promise<void> {
    await storage.setItem(PROFILE_INDEX_STORAGE_KEY, JSON.stringify(index));
  }

  function currentIndex(): ProfileIndex {
    return {
      ids: state.profiles.map((p) => p.id),
      activeProfileId: state.activeProfileId,
    };
  }

  async function saveProfile(profile: ServerProfile): Promise<void> {
    await writeProfile(profile);
    setState({
      ...state,
      profiles: state.profiles.map((p) => (p.id === profile.id ? profile : p)),
    });
  }

  async function doLoad(): Promise<ProfileStoreState> {
    setState({ ...state, status: "loading" });
    const index = parseIndex(await storage.getItem(PROFILE_INDEX_STORAGE_KEY));
    const profiles: ServerProfile[] = [];
    let loadError: string | null = null;
    for (const id of index.ids) {
      const profile = await readProfile(id);
      if (profile !== null) {
        profiles.push(profile);
      } else {
        loadError = `Saved server ${id} could not be read and was skipped.`;
      }
    }
    const activeProfileId =
      index.activeProfileId !== null &&
      profiles.some((p) => p.id === index.activeProfileId)
        ? index.activeProfileId
        : (profiles[0]?.id ?? null);
    setState({ status: "ready", profiles, activeProfileId, loadError });
    if (
      profiles.length !== index.ids.length ||
      activeProfileId !== index.activeProfileId
    ) {
      await writeIndex({ ids: profiles.map((p) => p.id), activeProfileId });
    }
    return state;
  }

  function load(): Promise<ProfileStoreState> {
    if (state.status === "ready") return Promise.resolve(state);
    if (!loadPromise) {
      loadPromise = doLoad().finally(() => {
        loadPromise = null;
      });
    }
    return loadPromise;
  }

  function mutate<T>(fn: () => Promise<T>): Promise<T> {
    const run = mutationChain.then(load).then(fn);
    mutationChain = run.catch(() => undefined);
    return run;
  }

  return {
    load,
    getSnapshot: () => state,
    subscribe(listener) {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    listProfiles: () => state.profiles,
    addProfile(input) {
      return mutate(async () => {
        const profile: ServerProfile = {
          ...input,
          id: generateId(),
          createdAt: now(),
        };
        await writeProfile(profile);
        const profiles = [...state.profiles, profile];
        const activeProfileId = state.activeProfileId ?? profile.id;
        await writeIndex({ ids: profiles.map((p) => p.id), activeProfileId });
        setState({ ...state, profiles, activeProfileId });
        return profile;
      });
    },

    updateProfile(id, patch) {
      return mutate(async () => {
        const existing = state.profiles.find((p) => p.id === id);
        if (!existing) throw new Error(`Unknown server profile: ${id}`);
        if (
          existing.mode === "direct" &&
          (patch.handle !== undefined || patch.credential !== undefined)
        ) {
          throw new Error("Direct profiles have no connect handle/credential");
        }
        if (
          existing.mode === "connect" &&
          (patch.access !== undefined || patch.serverKey !== undefined)
        ) {
          throw new Error("Connect profiles have no direct sign-in");
        }
        const profile: ServerProfile = {
          ...existing,
          ...withoutUndefined(patch),
        };
        await saveProfile(profile);
        return profile;
      });
    },

    followMovedServer(id, serverUrl) {
      return mutate(async () => {
        const existing = state.profiles.find((p) => p.id === id);
        if (
          existing?.mode !== "direct" ||
          existing.serverKey !== null ||
          existing.serverUrl === serverUrl
        ) {
          return false;
        }
        await saveProfile({ ...existing, serverUrl });
        return true;
      });
    },

    removeProfile(id) {
      return mutate(async () => {
        if (!state.profiles.some((p) => p.id === id)) return;
        const profiles = state.profiles.filter((p) => p.id !== id);
        const activeProfileId =
          state.activeProfileId === id
            ? (profiles[0]?.id ?? null)
            : state.activeProfileId;
        await writeIndex({ ids: profiles.map((p) => p.id), activeProfileId });
        setState({ ...state, profiles, activeProfileId });
        await storage.deleteItem(profileStorageKey(id));
        await storage.deleteItem(serverKeyStorageKey(id));
      });
    },

    setActiveProfile(id) {
      return mutate(async () => {
        if (id !== null && !state.profiles.some((p) => p.id === id)) {
          throw new Error(`Unknown server profile: ${id}`);
        }
        if (id === state.activeProfileId) return;
        await writeIndex({ ...currentIndex(), activeProfileId: id });
        setState({ ...state, activeProfileId: id });
      });
    },
  };
}
