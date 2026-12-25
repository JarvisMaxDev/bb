import { describe, expect, it } from "vitest";
import {
  appSettingsFromOlderServerSchema,
  defaultAppSettings,
  managedBranchPrefixSchema,
  MANAGED_BRANCH_PREFIX_MAX_LENGTH,
} from "../src/app-settings.js";

describe("managedBranchPrefixSchema", () => {
  it("accepts prefixes that start a valid branch name", () => {
    for (const prefix of ["bb/", "", "sawyer/wt-", "team/bb/", "wip_"]) {
      expect(managedBranchPrefixSchema.safeParse(prefix).success).toBe(true);
    }
  });

  it("rejects prefixes that cannot start a valid branch name", () => {
    for (const prefix of [
      " bb/",
      "bb //",
      "-bb/",
      "/bb/",
      "bb//",
      "bb../",
      "bb:",
      "bb~",
      "bb\\",
      "bb@{",
      ".bb/",
      "a".repeat(MANAGED_BRANCH_PREFIX_MAX_LENGTH + 1),
    ]) {
      expect(managedBranchPrefixSchema.safeParse(prefix).success).toBe(false);
    }
  });
});

describe("appSettingsFromOlderServerSchema", () => {
  it("reads settings from a server that does not know encryption yet", () => {
    const { localNetworkPlainHttpEnabled: _unknown, ...older } =
      defaultAppSettings;
    expect(
      appSettingsFromOlderServerSchema.parse({ ...older, removedSetting: 1 }),
    ).toEqual(older);
    expect(appSettingsFromOlderServerSchema.parse(defaultAppSettings)).toEqual(
      defaultAppSettings,
    );
  });
});
