import { useEffect, useRef, useState } from "react";
import toast from "react-hot-toast";

export type Tone = "good" | "neutral" | "warn" | "bad";
type Bait = {
  id: string;
  section: string;
  title: string;
  blurb: string;
  location: string;
  state: string;
  tone: Tone;
  enabled: boolean;
  changed: boolean;
  warning: string;
};
export type Entry = {
  id: number;
  process: string;
  what: string;
  path: string;
  state: string;
  note: string;
  tone: Tone;
  waiting: boolean;
  removed: boolean;
};
type Shield = {
  on: boolean;
  state: string;
  tone: Tone;
  blocked: string;
  lookups: string;
  share: number;
  lists: Array<{
    id: string;
    title: string;
    blurb: string;
    meta: string;
    enabled: boolean;
  }>;
  recent: Array<{ domain: string; detail: string }>;
  allowed: string[];
  resolvers: Array<{
    id: string;
    title: string;
    blurb: string;
    chosen: boolean;
  }>;
};
type AppRow = {
  path: string;
  name: string;
  detail: string;
  hosts: string;
  online: boolean;
  blocked: boolean;
  can_block: boolean;
  note: string;
};
export type Snapshot = {
  revision: number;
  read_only: boolean;
  review_needed: boolean;
  headline: string;
  detail: string;
  tone: Tone;
  service: string;
  service_tone: Tone;
  modules: Array<{ id: string; name: string; state: string; tone: Tone }>;
  round: null | {
    when: string;
    elapsed: number;
    stations: Array<{ label: string; count: string; marks: string[] }>;
  };
  alert: null | { title: string; detail: string; bait_id: string };
  watching: boolean;
  armed: number;
  baits: Bait[] | null;
  catch_alert: null | { id: number; title: string; detail: string };
  waiting: number;
  history: Entry[] | null;
  shield: Shield | null;
  apps: AppRow[] | null;
};
type Request =
  | { type: "check_baits" }
  | {
      type: "set_bait_enabled" | "set_shield_list";
      id: string;
      enabled: boolean;
    }
  | { type: "replant_bait" | "set_shield_resolver"; id: string }
  | { type: "resolve_catch"; id: number; action: "allow" | "remove" }
  | { type: "set_shield_enabled"; enabled: boolean }
  | { type: "set_app_blocked"; path: string; blocked: boolean }
  | { type: "set_site_allowed"; domain: string; allowed: boolean };

interface Desktop {
  core: {
    invoke<T = unknown>(
      name: string,
      args?: Record<string, unknown>,
    ): Promise<T>;
  };
  event: {
    listen(
      name: "screen",
      handler: (e: { payload: Snapshot }) => void,
    ): Promise<() => void>;
  };
  window: {
    getCurrentWindow(): {
      minimize(): Promise<void>;
      toggleMaximize(): Promise<void>;
      close(): Promise<void>;
      isMaximized(): Promise<boolean>;
      onResized(cb: () => void): Promise<() => void>;
    };
  };
}
declare global {
  interface Window {
    __TAURI__?: Desktop;
  }
}
export const desktop = window.__TAURI__;
export function errorToast(error: unknown) {
  toast.error(String(error), { duration: 7000 });
}
export function useSnapshot() {
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [error, setError] = useState("");
  const [attempt, retry] = useState(0);
  useEffect(() => {
    let live = true;
    let unlisten: (() => void) | undefined;
    const accept = (s: Snapshot | null) => {
      if (live && s)
        setSnapshot((old) => (old && s.revision <= old.revision ? old : s));
    };
    const connect = async () => {
      if (!desktop) throw Error("Open Carbon from the Windows desktop app.");
      const stop = await desktop.event.listen("screen", ({ payload }) =>
        accept(payload),
      );
      if (!live) {
        stop();
        return;
      }
      unlisten = stop;
      accept(await desktop.core.invoke<Snapshot | null>("screen"));
    };
    setError("");
    connect().catch((e) => {
      if (live) setError(String(e));
    });
    return () => {
      live = false;
      unlisten?.();
    };
  }, [attempt]);
  return { snapshot, error, retry: () => retry((a) => a + 1) };
}

export function useActions() {
  const running = useRef(new Set<string>());
  const [pending, setPending] = useState(new Set<string>());
  async function send(key: string, request: Request, message: string) {
    if (!desktop || running.current.has(key)) return;
    running.current.add(key);
    setPending(new Set(running.current));
    try {
      await desktop.core.invoke("send", { request });
      toast.success(message);
    } catch (e) {
      errorToast(e);
    } finally {
      running.current.delete(key);
      setPending(new Set(running.current));
    }
  }
  return { send, busy: (key: string) => pending.has(key) };
}
export type Actions = ReturnType<typeof useActions>;
