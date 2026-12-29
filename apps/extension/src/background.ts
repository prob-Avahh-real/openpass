import { ExtensionSessionGuard } from "./lib/session-guard";

declare const chrome: {
  alarms: {
    create(name: string, info: { delayInMinutes: number }): void;
    clear(name: string): void;
    onAlarm: { addListener(cb: (alarm: { name: string }) => void): void };
  };
  runtime: {
    id: string;
    getURL(path: string): string;
    onMessage: {
      addListener(
        cb: (
          msg: Record<string, unknown>,
          sender: { id?: string; url?: string; tab?: { id?: number } },
          sendResponse: (res: unknown) => void
        ) => boolean | void
      ): void;
    };
  };
  tabs: {
    query(q: { active: boolean; currentWindow: boolean }): Promise<Array<{ id?: number; url?: string }>>;
  };
  scripting: {
    executeScript(opts: {
      target: { tabId: number; allFrames?: boolean };
      func: (username: string, password: string) => boolean;
      args: [string, string];
    }): Promise<unknown>;
  };
};

const AUTOLOCK_ALARM = "openpass-autolock";
const DEFAULT_LOCK_MINUTES = 5;
const guard = new ExtensionSessionGuard();

function isTrustedSender(sender: { id?: string; url?: string; tab?: { id?: number } }): boolean {
  if (!sender || sender.id !== chrome.runtime.id) return false;
  if (sender.tab) return false;
  const url = sender.url ?? "";
  return url.startsWith(chrome.runtime.getURL(""));
}

function scheduleAutoLock(minutes = DEFAULT_LOCK_MINUTES): void {
  chrome.alarms.clear(AUTOLOCK_ALARM);
  chrome.alarms.create(AUTOLOCK_ALARM, { delayInMinutes: Math.max(1, minutes) });
}

function injectCredentialsIntoPage(username: string, password: string): boolean {
  if (window !== window.top) return false;
  const pwInput = document.querySelector<HTMLInputElement>(
    'input[type="password"]:not([disabled]):not([readonly])'
  );
  if (!pwInput) return false;

  const form = pwInput.form ?? document;
  const userInput = form.querySelector<HTMLInputElement>(
    'input[type="email"], input[type="text"], input[autocomplete="username"]'
  );

  const setNativeValue = (el: HTMLInputElement, val: string) => {
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
    if (setter) setter.call(el, val);
    else el.value = val;
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  };

  if (userInput && username) setNativeValue(userInput, username);
  if (password) setNativeValue(pwInput, password);
  return true;
}

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === AUTOLOCK_ALARM) {
    guard.lock();
  }
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!isTrustedSender(sender)) {
    sendResponse({ ok: false, error: "UNTRUSTED_SENDER" });
    return false;
  }

  const type = String(msg.type ?? "");

  if (type === "GET_STATUS") {
    sendResponse({ ok: true, unlocked: guard.isUnlocked() });
    return false;
  }

  if (type === "LOCK") {
    guard.lock();
    chrome.alarms.clear(AUTOLOCK_ALARM);
    sendResponse({ ok: true });
    return false;
  }

  if (type === "SET_UNLOCKED_PAYLOAD") {
    const payload = msg.payload as Parameters<ExtensionSessionGuard["unlock"]>[0];
    const keyBytes =
      msg.keyBytes instanceof Uint8Array
        ? msg.keyBytes
        : Array.isArray(msg.keyBytes)
          ? new Uint8Array(msg.keyBytes as number[])
          : new Uint8Array(32);
    const lockMinutes =
      typeof msg.lockMinutes === "number" ? msg.lockMinutes : DEFAULT_LOCK_MINUTES;
    guard.unlock(payload, keyBytes);
    scheduleAutoLock(lockMinutes);
    sendResponse({ ok: true });
    return false;
  }

  if (type === "GET_MATCHES") {
    void chrome.tabs.query({ active: true, currentWindow: true }).then((tabs) => {
      const activeUrl = tabs[0]?.url ?? "";
      const res = guard.getMatchesForUrl(activeUrl);
      if (res.ok) scheduleAutoLock();
      sendResponse({ ...res, activeUrl });
    });
    return true;
  }

  if (type === "GET_SECRET") {
    const itemId = String(msg.itemId ?? "");
    const field = msg.field === "totp" ? "totp" : "password";
    void chrome.tabs.query({ active: true, currentWindow: true }).then((tabs) => {
      const activeUrl = tabs[0]?.url ?? "";
      sendResponse(guard.getSecretForUrl(itemId, activeUrl, field));
    });
    return true;
  }

  if (type === "FILL_ACTIVE_TAB") {
    const itemId = String(msg.itemId ?? "");
    void chrome.tabs.query({ active: true, currentWindow: true }).then(async (tabs) => {
      const tab = tabs[0];
      if (!tab?.id || !tab.url) {
        sendResponse({ ok: false, error: "NO_ACTIVE_TAB" });
        return;
      }
      const cred = guard.getFillCredentialForUrl(itemId, tab.url);
      if (!cred.ok) {
        sendResponse(cred);
        return;
      }
      await chrome.scripting.executeScript({
        target: { tabId: tab.id, allFrames: false },
        func: injectCredentialsIntoPage,
        args: [cred.username, cred.password],
      });
      scheduleAutoLock();
      sendResponse({ ok: true });
    });
    return true;
  }

  sendResponse({ ok: false, error: "UNKNOWN_MESSAGE" });
  return false;
});
