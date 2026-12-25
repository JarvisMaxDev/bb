import { describe, expect, it, vi } from "vitest";
import { renderServerUrlDialogHtml } from "../src/server-url-dialog.js";

vi.mock("electron", () => ({
  BrowserWindow: class {},
  ipcMain: {},
  screen: {},
}));

describe("renderServerUrlDialogHtml", () => {
  it("asks for a code when a server is added or edited, not when it is renamed", () => {
    const render = (mode: "add" | "edit" | "rename", focusCode = false) =>
      renderServerUrlDialogHtml({
        focusCode,
        initialName: null,
        initialUrl: "https://bb.example",
        mode,
      });
    expect(render("add")).toContain('name="code"');
    expect(render("add")).not.toContain("data-focus");
    expect(render("edit", true)).toContain("data-focus");
    expect(render("rename")).not.toContain('name="code"');
  });
});
