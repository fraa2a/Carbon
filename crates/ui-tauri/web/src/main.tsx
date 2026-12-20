import { useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import { Toaster } from "react-hot-toast";
import {
  LayoutDashboard,
  Layers3,
  Globe2,
  Network,
  History,
  Settings2,
  Minus,
  Square,
  Copy,
  X,
  RefreshCw,
  LockKeyhole,
} from "lucide-react";
import { desktop, errorToast, useActions, useSnapshot } from "./bridge";
import { Button } from "./components/ui/button";
import { pages, type Page } from "./pages";
import "../style.css";

const nav = {
  Overview: LayoutDashboard,
  Baits: Layers3,
  Network: Globe2,
  Apps: Network,
  History,
  Settings: Settings2,
};
const info: Record<Page, string> = {
  Overview: "",
  Baits: "Decoy files and their current placement.",
  Network: "System DNS activity, filters and provider.",
  Apps: "Manage network access for programs on this device.",
  History: "Review unexpected file access and earlier decisions.",
  Settings: "Desktop preferences and service information.",
};
const win = desktop?.window.getCurrentWindow();
function Frame() {
  const [maximized, setMaximized] = useState(false);
  useEffect(() => {
    if (!win) return;
    const check = () => win.isMaximized().then(setMaximized).catch(errorToast);
    check();
    const stop = win.onResized(check);
    return () => {
      void stop.then((fn) => fn()).catch(errorToast);
    };
  }, []);
  return (
    <header className="frame" data-tauri-drag-region="">
      <div data-tauri-drag-region="" className="brand">
        <img src="./carbon.png" alt="" />
        Carbon
      </div>
      <div className="window-actions">
        <button
          aria-label="Minimize"
          onClick={() => win?.minimize().catch(errorToast)}
        >
          <Minus />
        </button>
        <button
          aria-label={maximized ? "Restore window" : "Maximize"}
          onClick={() => win?.toggleMaximize().catch(errorToast)}
        >
          {maximized ? <Copy /> : <Square />}
        </button>
        <button
          aria-label="Close to tray"
          onClick={() => win?.close().catch(errorToast)}
        >
          <X />
        </button>
      </div>
    </header>
  );
}
function App() {
  const { snapshot: s, error, retry } = useSnapshot();
  const [page, go] = useState<Page>("Overview");
  const actions = useActions();
  const content = useRef<HTMLElement>(null);
  const prev = useRef<number | null>(null);
  useEffect(() => {
    const id =
      s?.catch_alert?.id ?? (s?.read_only && s.review_needed ? -1 : null);
    if (id !== null && prev.current !== id) go("Overview");
    prev.current = id;
  }, [s?.catch_alert?.id, s?.read_only, s?.review_needed]);
  useEffect(() => {
    content.current?.scrollTo(0, 0);
  }, [page]);
  const View = pages[page];
  const disabled = !!error || !s || s.service_tone !== "good";
  const manage = !disabled && !s?.read_only;
  return (
    <>
      <Frame />
      <div className="shell">
        <aside>
          <nav aria-label="Main">
            {(Object.keys(nav) as Page[]).map((name) => {
              const Icon = nav[name];
              return (
                <button
                  key={name}
                  title={name}
                  aria-label={name}
                  aria-current={page === name ? "page" : undefined}
                  onClick={() => go(name)}
                >
                  <Icon />
                  <span>{name}</span>
                  {name === "History" && manage && !!s?.waiting && (
                    <b>{s.waiting}</b>
                  )}
                </button>
              );
            })}
          </nav>
        </aside>
        <main ref={content}>
          <div className="page" key={page}>
            <div className="title">
              <div>
                <h1>{page}</h1>
                {info[page] && <p>{info[page]}</p>}
              </div>
              {manage && page === "Baits" && (
                <Button
                  variant="outline"
                  disabled={actions.busy("check")}
                  onClick={() =>
                    actions.send(
                      "check",
                      { type: "check_baits" },
                      "Bait check complete",
                    )
                  }
                >
                  <RefreshCw
                    className={actions.busy("check") ? "animate-spin" : ""}
                  />
                  {actions.busy("check") ? "Checking" : "Check now"}
                </Button>
              )}
            </div>
            {error ? (
              <div className="callout warn" role="alert">
                {error}
                <Button variant="outline" onClick={retry}>
                  Retry
                </Button>
              </div>
            ) : !s ? (
              <p role="status">Connecting to the Carbon service…</p>
            ) : !manage && page !== "Settings" && page !== "Overview" ? (
              <div className="callout warn">
                <LockKeyhole />
                <div>
                  <h2>
                    {disabled ? "Waiting for service" : "Health-only session"}
                  </h2>
                  <p>
                    {disabled
                      ? s.detail
                      : "Exit Carbon from the tray, then open it as administrator to view private activity or change settings."}
                  </p>
                </div>
              </div>
            ) : (
              <View s={s} actions={actions} go={go} />
            )}
          </div>
        </main>
      </div>
      <Toaster
        position="bottom-right"
        gutter={10}
        toastOptions={{
          duration: 3200,
          style: {
            background: "#252525",
            color: "#f8fafc",
            border: "1px solid #3C3C3C",
            borderRadius: "2px",
            fontSize: "12px",
            overflowWrap: "anywhere",
          },
          success: { iconTheme: { primary: "#78d39a", secondary: "#1E1E1E" } },
        }}
      />
    </>
  );
}
createRoot(document.getElementById("app")!).render(<App />);
