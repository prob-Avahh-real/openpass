export interface DesktopOpenedVault {
  file_name: string;
  contents: string;
}

function hasTauriInternals(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export function isDesktopApp(): boolean {
  return hasTauriInternals();
}

async function invokeDesktop<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  const { invoke } = await import("@tauri-apps/api/core");
  return invoke<T>(command, args);
}

export async function takePendingDesktopVault(): Promise<DesktopOpenedVault | null> {
  if (!isDesktopApp()) return null;
  return invokeDesktop<DesktopOpenedVault | null>("take_pending_vault");
}

export async function listenForDesktopVaultOpen(
  onOpen: (vault: DesktopOpenedVault) => void,
  onError?: (message: string) => void
): Promise<() => void> {
  if (!isDesktopApp()) {
    return () => undefined;
  }
  const { listen } = await import("@tauri-apps/api/event");
  const unlistenOpen = await listen<DesktopOpenedVault>("opvault-opened", (event) => {
    onOpen(event.payload);
  });
  const unlistenError = await listen<string>("opvault-open-error", (event) => {
    onError?.(event.payload);
  });
  return () => {
    unlistenOpen();
    unlistenError();
  };
}

export async function pickAndOpenDesktopVault(): Promise<DesktopOpenedVault | null> {
  if (!isDesktopApp()) return null;
  return invokeDesktop<DesktopOpenedVault | null>("pick_and_open_vault");
}

export async function pickAndSaveDesktopVault(
  contents: string,
  defaultName: string
): Promise<string | null> {
  if (!isDesktopApp()) return null;
  return invokeDesktop<string | null>("pick_and_save_vault", {
    contents,
    defaultName,
  });
}

export async function saveCurrentDesktopVault(contents: string): Promise<boolean> {
  if (!isDesktopApp()) return false;
  return invokeDesktop<boolean>("save_current_vault", { contents });
}

export async function currentDesktopVaultFileName(): Promise<string | null> {
  if (!isDesktopApp()) return null;
  return invokeDesktop<string | null>("current_vault_file_name");
}

export async function pickAndSaveDesktopExport(
  contents: string,
  defaultName: string
): Promise<string | null> {
  if (!isDesktopApp()) return null;
  return invokeDesktop<string | null>("pick_and_save_export", {
    contents,
    defaultName,
  });
}
