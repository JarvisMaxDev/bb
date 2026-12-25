import { ipcRenderer } from "electron";
import {
  BB_DESKTOP_SERVER_URL_DIALOG_CANCEL_CHANNEL,
  BB_DESKTOP_SERVER_URL_DIALOG_RESIZE_CHANNEL,
  BB_DESKTOP_SERVER_URL_DIALOG_SUBMIT_CHANNEL,
  serverUrlDialogSubmitResponseSchema,
} from "./server-url-dialog-ipc.js";

window.addEventListener("DOMContentLoaded", () => {
  const form = document.querySelector("form");
  const input = document.querySelector<HTMLInputElement>("input[name=url]");
  const nameInput =
    document.querySelector<HTMLInputElement>("input[name=name]");
  const codeInput =
    document.querySelector<HTMLInputElement>("input[name=code]");
  const save = document.querySelector<HTMLButtonElement>("button[type=submit]");
  const error = document.querySelector<HTMLElement>("[data-error]");
  const cancel = document.querySelector<HTMLButtonElement>(
    "button[data-cancel]",
  );
  if (
    form === null ||
    input === null ||
    nameInput === null ||
    save === null ||
    error === null ||
    cancel === null
  ) {
    return;
  }

  const focused = input.readOnly
    ? nameInput
    : codeInput?.dataset.focus === undefined
      ? input
      : codeInput;
  focused.focus();
  focused.select();

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    if (save.disabled) return;
    save.disabled = true;
    error.textContent = "";
    void ipcRenderer
      .invoke(BB_DESKTOP_SERVER_URL_DIALOG_SUBMIT_CHANNEL, {
        code: codeInput?.value ?? "",
        name: nameInput.value,
        url: input.value,
      })
      .then((payload: unknown) => {
        const parsed = serverUrlDialogSubmitResponseSchema.safeParse(payload);
        if (parsed.success && parsed.data.ok) return;
        error.textContent =
          parsed.success && !parsed.data.ok
            ? parsed.data.message
            : "bb could not save this server.";
        ipcRenderer.send(BB_DESKTOP_SERVER_URL_DIALOG_RESIZE_CHANNEL);
      })
      .catch(() => {
        error.textContent = "bb could not save this server.";
      })
      .finally(() => {
        save.disabled = false;
      });
  });

  cancel.addEventListener("click", () => {
    ipcRenderer.send(BB_DESKTOP_SERVER_URL_DIALOG_CANCEL_CHANNEL);
  });

  window.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !event.isComposing) {
      ipcRenderer.send(BB_DESKTOP_SERVER_URL_DIALOG_CANCEL_CHANNEL);
    }
  });
});
