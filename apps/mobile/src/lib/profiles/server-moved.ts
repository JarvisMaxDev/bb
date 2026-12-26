import type { ServerMovedResponse } from "../sdk/mobile-fetch";
import type { ProfileStore } from "./profile-store";

export interface ServerMovedProfileHandler {
  handle(profileId: string, moved: ServerMovedResponse): Promise<boolean>;
}

export interface CreateServerMovedProfileHandlerDeps {
  store: Pick<ProfileStore, "followMovedServer" | "listProfiles" | "load">;
  notify(message: string): void;
}

export function createServerMovedProfileHandler(
  deps: CreateServerMovedProfileHandlerDeps,
): ServerMovedProfileHandler {
  let chain: Promise<unknown> = Promise.resolve();
  const announced = new Set<string>();

  async function apply(
    profileId: string,
    moved: ServerMovedResponse,
  ): Promise<boolean> {
    await deps.store.load();
    const profile = deps.store
      .listProfiles()
      .find((candidate) => candidate.id === profileId);
    if (
      profile === undefined ||
      profile.mode !== "direct" ||
      profile.serverUrl === moved.serverUrl
    ) {
      return false;
    }
    if (profile.serverKey !== null) {
      const move = `${profileId} ${moved.serverUrl}`;
      if (!announced.has(move)) {
        announced.add(move);
        deps.notify(
          `Server moved to ${moved.toHostName}. Pair this phone with it again.`,
        );
      }
      return false;
    }
    if (!(await deps.store.followMovedServer(profileId, moved.serverUrl))) {
      return false;
    }
    deps.notify(`Server moved to ${moved.toHostName}`);
    return true;
  }

  return {
    handle(profileId, moved) {
      const run = chain.then(() => apply(profileId, moved));
      chain = run.catch(() => undefined);
      return run;
    },
  };
}
