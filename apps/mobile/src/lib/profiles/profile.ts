import { z } from "zod";
import { isLoopbackHost } from "./direct-url";

export const PROFILE_LABEL_MAX_LENGTH = 64;
const TAILSCALE_ADDRESS =
  /^(?:100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+|\[fd7a:115c:a1e0:.*\])$/u;

const profileBaseSchema = z.object({
  id: z.string().min(1),
  serverUrl: z.string().url(),
  label: z.string().min(1).max(PROFILE_LABEL_MAX_LENGTH),
  createdAt: z.number().int().nonnegative(),
});

export const directServerAccessSchema = z
  .object({ credentialId: z.string().min(1) })
  .strict();

const directServerProfileSchema = profileBaseSchema
  .extend({
    mode: z.literal("direct"),
    access: directServerAccessSchema.nullable(),
  })
  .strict();

const connectServerProfileSchema = profileBaseSchema
  .extend({
    mode: z.literal("connect"),
    handle: z.string().min(1),
    credential: z.string().min(1),
  })
  .strict();

export const storedServerProfileSchema = z.discriminatedUnion("mode", [
  directServerProfileSchema,
  connectServerProfileSchema,
]);

export type DirectServerAccess = z.infer<typeof directServerAccessSchema>;
export type StoredServerProfile = z.infer<typeof storedServerProfileSchema>;
export type DirectServerProfile = z.infer<typeof directServerProfileSchema> & {
  serverKey: string | null;
};
export type ConnectServerProfile = z.infer<typeof connectServerProfileSchema>;
export type ServerProfile = DirectServerProfile | ConnectServerProfile;
export function usesPlainHttp(profile: ServerProfile): boolean {
  if (profile.mode !== "direct" || profile.serverKey !== null) return false;
  const { hostname, protocol } = new URL(profile.serverUrl);
  return (
    protocol === "http:" &&
    !isLoopbackHost(hostname) &&
    !TAILSCALE_ADDRESS.test(hostname)
  );
}

export type NewServerProfile =
  | Omit<DirectServerProfile, "id" | "createdAt">
  | Omit<ConnectServerProfile, "id" | "createdAt">;

export type ServerProfilePatch = Partial<
  Pick<ConnectServerProfile, "label" | "serverUrl" | "handle" | "credential"> &
    Pick<DirectServerProfile, "access" | "serverKey">
>;
