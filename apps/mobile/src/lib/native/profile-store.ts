import {
  createProfileStore,
  type ProfileStore,
} from "../profiles/profile-store";
import { expoSecureStorage } from "./expo-secure-storage";
import { getServerKeyGuard } from "./pinned-tls";

let instance: ProfileStore | null = null;

export function getProfileStore(): ProfileStore {
  if (!instance) {
    instance = createProfileStore({
      storage: expoSecureStorage,
      applyServerKeys: (profiles) => getServerKeyGuard().setServers(profiles),
    });
  }
  return instance;
}
