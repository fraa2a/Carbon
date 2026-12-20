import { useEffect, useRef, useState } from "react";
import toast from "react-hot-toast";

export type Tone = "good" | "neutral" | "warn" | "bad";
export type BaitKind =
  "files" | "browsers" | "wallets" | "apps" | "credentials";
export type Bait = {
  id: string;
  kind: BaitKind;
  title: string;
  blurb: string;
  location: string;
  enabled: boolean;
  changed: boolean;
  planted: boolean;
  reason: string;
  warning: string;
};
export type Fate = "waiting" | "quarantined" | "closed" | "trusted" | "allowed";
export type IncidentExplanation = {
  what_happened: string;
  program: string;
  data_at_risk: string;
  actions_taken: string;
  recommended_next: string;
  observed_facts?: string[];
  deductions?: string[];
  timeline?: string[];
};
export type Entry = {
  id: number;
  at: number;
  process: string;
  what: string;
  ago: string;
  path: string;
  fate: Fate;
  held: boolean;
  done: string;
  note: string;
  parent: string;
  cmdline: string;
  hash: string;
  signed: boolean | null;
  downloaded: boolean;
  shared: boolean;
  isolation?: string;
  risk_level?: string;
  explanation?: IncidentExplanation | null;
};
export type DnsMode = "compatible" | "balanced" | "strict";
export type Shield = {
  on: boolean;
  state: string;
  tone: Tone;
  blocked_today: string;
  lookups_today: string;
  lists: Array<{
    id: string;
    title: string;
    blurb: string;
    meta: string;
    enabled: boolean;
  }>;
  blocked: string[];
  allowed: string[];
  resolvers: Array<{
    id: string;
    title: string;
    blurb: string;
    chosen: boolean;
  }>;
  dns_mode?: DnsMode;
};
export type AppRow = {
  path: string;
  name: string;
  status: string;
  connections: number;
  hosts: string[];
  online: boolean;
  listening: boolean;
  windows: boolean;
  blocked: boolean;
  can_block: boolean;
  note: string;
};
export type Agents = {
  on: boolean;
  strict: boolean;
  agents: Array<{
    id: string;
    name: string;
    status: string;
    path: string;
    tone: Tone;
    enabled: boolean;
  }>;
  bypasses: Array<{ title: string; detail: string }>;
};
export type PageName =
  "Overview" | "Baits" | "Sites" | "Apps" | "History" | "Settings";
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
  problems: Array<{
    title: string;
    detail: string;
    tone: Tone;
    page: PageName;
  }>;
  av_line: string;
  av_on: boolean;
  agents: Agents | null;
  trusted: Array<{ path: string; sha256: string; detail: string }> | null;
  watching: boolean;
  baits_checked: string;
  baits: Bait[] | null;
  catch_alert: Entry | null;
  waiting: number;
  history: Entry[] | null;
  shield: Shield | null;
  apps: AppRow[] | null;
};
export type LatencyBreakdown = {
  event_to_identify_ms: number | null;
  event_to_decision_ms: number | null;
  event_to_freeze_ms: number | null;
  event_to_isolate_ms: number | null;
  event_to_forensics_ms: number | null;
};
export type TestCheck = {
  id: string;
  label: string;
  outcome: "passed" | "failed" | "skipped";
  detail?: string | null;
  duration_ms?: number | null;
};
/** What the safe test saw. `null` means that step was not checked. */
export type TestReport = {
  bait: string | null;
  caught_in_ms: number | null;
  frozen: boolean | null;
  offline: boolean | null;
  site_blocked: boolean | null;
  problem: string | null;
  offline_ipv6?: boolean | null;
  offline_udp?: boolean | null;
  quarantine_verified?: boolean | null;
  restore_verified?: boolean | null;
  events_lost?: number | null;
  checked_at?: number | null;
  latency?: LatencyBreakdown | null;
  checks?: TestCheck[];
};
export type CatchAction = "allow" | "remove" | "kill" | "unfreeze_once";
export type Request =
  | { type: "check_baits" | "clear_history" }
  | {
      type: "set_bait_enabled" | "set_shield_list" | "set_agent_enabled";
      id: string;
      enabled: boolean;
    }
  | {
      type:
        "set_all_baits_enabled" | "set_shield_enabled" | "set_agents_enabled";
      enabled: boolean;
    }
  | { type: "set_agent_mode"; mode: "strict" | "permissive" }
  | { type: "replant_bait" | "set_shield_resolver"; id: string }
  | { type: "set_shield_dns_mode"; mode: DnsMode }
  | { type: "revoke_all_trust" }
  | { type: "resolve_catch"; id: number; action: CatchAction }
  | { type: "forget_catch" | "delete_quarantined"; id: number }
  | { type: "set_app_blocked"; path: string; blocked: boolean }
  | { type: "set_site_allowed"; domain: string; allowed: boolean }
  | { type: "set_site_blocked"; domain: string; blocked: boolean }
  | { type: "revoke_trust"; path: string; sha256?: string };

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
/** An empty error was already shown by Windows or the elevated Carbon. */
export function errorToast(error: unknown) {
  if (error === "") return;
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
  /** Runs one job per key at a time. Resolves to whether it worked. */
  async function run(key: string, job: () => Promise<unknown>, done?: string) {
    if (!desktop || running.current.has(key)) return false;
    running.current.add(key);
    setPending(new Set(running.current));
    try {
      await job();
      if (done) toast.success(done);
      return true;
    } catch (e) {
      errorToast(e);
      return false;
    } finally {
      running.current.delete(key);
      setPending(new Set(running.current));
    }
  }
  const send = (key: string, request: Request, done?: string) =>
    run(key, () => desktop!.core.invoke("send", { request }), done);
  return { run, send, busy: (key: string) => pending.has(key) };
}
export type Actions = ReturnType<typeof useActions>;

export const showInFolder = (path: string) =>
  desktop?.core.invoke("show_in_folder", { path }).catch(errorToast);

type Program = { title: string; icon: string };
const unknown: Program = { title: "", icon: "" };
const programs = new Map<string, Promise<Program>>();
function readProgram(path: string) {
  let found = programs.get(path);
  if (!found) {
    found = desktop!.core
      .invoke<{ title: string; icon: number[] }>("program_details", { path })
      .then(({ title, icon }) => ({
        title,
        icon: icon.length
          ? "data:image/png;base64," + btoa(String.fromCharCode(...icon))
          : "",
      }))
      // A program whose file cannot be read keeps its plain name.
      .catch(() => unknown);
    programs.set(path, found);
  }
  return found;
}
/** Names and icons of program files, filled in once Windows answers. */
export function usePrograms(paths: string[]) {
  const [known, setKnown] = useState<Record<string, Program>>({});
  const key = paths.join("|");
  useEffect(() => {
    let live = true;
    void Promise.all(
      paths
        .filter(Boolean)
        .map(async (path) => [path, await readProgram(path)] as const),
    ).then((all) => live && setKnown(Object.fromEntries(all)));
    return () => {
      live = false;
    };
  }, [key]);
  return (path: string) => known[path] ?? unknown;
}
