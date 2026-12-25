import type { SystemConfigResponse } from "@bb/server-contract";
import { z } from "zod";

const olderServerSchema = z.object({
  generalSettings: z.object({
    localNetworkPlainHttpEnabled: z.boolean().default(true),
  }),
  serverAccess: z.object({
    localNetwork: z.object({
      encryptedUrls: z.array(z.string()).default([]),
      serverKey: z.string().nullable().default(null),
    }),
  }),
});

export function localNetworkEncryption(
  config: Pick<SystemConfigResponse, "generalSettings" | "serverAccess">,
) {
  const { generalSettings, serverAccess } = olderServerSchema.parse(config);
  return {
    ...serverAccess.localNetwork,
    plainHttpEnabled: generalSettings.localNetworkPlainHttpEnabled,
  };
}
