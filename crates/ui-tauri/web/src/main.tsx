import {
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type CSSProperties,
} from "react";
import { createRoot } from "react-dom/client";
import { Toaster } from "react-hot-toast";
import { Tooltip } from "radix-ui";
import {
  desktop,
  errorToast,
  useActions,
  useSnapshot,
  type PageName,
  type Snapshot,
} from "./bridge";
import { Empty, Loading, Tip } from "./components/common";
import { Button } from "./components/ui/button";
import { Icon, type IconName } from "./icons";
import { pages } from "./pages";
import { Offline } from "./pages/offline";
import { AdminButton } from "./pages/overview";
import "../style.css";

const nav: Array<{
  page: PageName;
  label: string;
  icon: IconName;
  active: IconName;
}> = [
  { page: "Overview", label: "Overview", icon: "home", active: "home-bold" },
  { page: "Baits", label: "Baits", icon: "decoy", active: "decoy-bold" },
  { page: "Sites", label: "Site blocker", icon: "sites", active: "sites-bold" },
  { page: "Apps", label: "Apps", icon: "apps", active: "apps-bold" },
  {
    page: "History",
    label: "History",
    icon: "history",
    active: "history-bold",
  },
  {
    page: "Settings",
    label: "Settings",
    icon: "settings",
    active: "settings-bold",
  },
];

/** The few words at the end of a sidebar item. */
function metaOf(page: PageName, s: Snapshot) {
  if (page === "Baits" && s.baits) {
    const placed = s.baits.filter((b) => b.planted).length;
    return placed ? `${placed} on` : "Off";
  }
  if (page === "Sites" && s.shield) return s.shield.on ? "On" : "Off";
  return "";
}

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
          <Icon name="window-minimize" />
        </button>
        <button
          aria-label={maximized ? "Restore window" : "Maximize"}
          onClick={() => win?.toggleMaximize().catch(errorToast)}
        >
          <Icon name={maximized ? "window-restore" : "window-maximize"} />
        </button>
        <button
          aria-label="Close to tray"
          onClick={() => win?.close().catch(errorToast)}
        >
          <Icon name="close" />
        </button>
      </div>
    </header>
  );
}

function Sidebar({
  page,
  go,
  s,
}: {
  page: PageName;
  go: (page: PageName) => void;
  s: Snapshot | null;
}) {
  const list = useRef<HTMLElement>(null);
  const [top, setTop] = useState(0);
  // The highlight slides to the current item, also when the window resizes.
  useLayoutEffect(() => {
    const element = list.current!;
    const place = () =>
      setTop(
        element.querySelector<HTMLElement>("[aria-current]")?.offsetTop ?? 0,
      );
    place();
    const watch = new ResizeObserver(place);
    watch.observe(element);
    return () => watch.disconnect();
  }, [page]);
  return (
    <nav
      aria-label="Main"
      ref={list}
      style={{ "--at": top + "px" } as CSSProperties}
    >
      {nav.map(({ page: name, label, icon, active }) => {
        const current = page === name;
        const meta = s ? metaOf(name, s) : "";
        const waiting = name === "History" ? (s?.waiting ?? 0) : 0;
        return (
          <Tip key={name} label={label} side="right">
            <button
              aria-label={waiting ? `${label}, ${waiting} waiting` : label}
              aria-current={current ? "page" : undefined}
              onClick={() => go(name)}
            >
              <Icon name={current ? active : icon} />
              <span>{label}</span>
              {meta && <small>{meta}</small>}
              {waiting > 0 && <b>{waiting}</b>}
            </button>
          </Tip>
        );
      })}
    </nav>
  );
}

function App() {
  const { snapshot: s, error, retry } = useSnapshot();
  const [page, go] = useState<PageName>("Overview");
  const actions = useActions();
  const content = useRef<HTMLElement>(null);
  const seen = useRef<number | null>(null);
  useEffect(() => {
    const id =
      s?.catch_alert?.id ?? (s?.read_only && s.review_needed ? -1 : null);
    if (id !== null && seen.current !== id) go("Overview");
    seen.current = id;
  }, [s?.catch_alert?.id, s?.read_only, s?.review_needed]);
  useEffect(() => {
    content.current?.scrollTo(0, 0);
  }, [page]);

  const offline = !error && s?.service_tone === "bad";
  const manage = !error && s?.service_tone === "good" && !s.read_only;
  const View = pages[page];
  const open = manage || page === "Overview" || page === "Settings";
  return (
    <Tooltip.Provider delayDuration={300}>
      <Frame />
      <div className="shell">
        {!offline && <Sidebar page={page} go={go} s={manage ? s : null} />}
        <main ref={content}>
          <div className="page" key={page}>
            {error ? (
              <div role="alert">
                <Empty
                  icon="warning"
                  title="Carbon could not start its window"
                  action={
                    <Button variant="outline" onClick={retry}>
                      Retry
                    </Button>
                  }
                >
                  {error}
                </Empty>
              </div>
            ) : !s ? (
              <Loading>Reaching the Carbon service</Loading>
            ) : offline ? (
              <Offline s={s} actions={actions} />
            ) : open ? (
              <View s={s} actions={actions} go={go} manage={manage} />
            ) : s.service_tone !== "good" ? (
              <Loading>{s.detail}</Loading>
            ) : (
              <Empty
                icon="lock"
                title="Administrator only"
                action={<AdminButton actions={actions} />}
              >
                What Carbon finds and how it is set up stay hidden from other
                programs on this PC.
              </Empty>
            )}
          </div>
        </main>
      </div>
      <Toaster
        position="bottom-right"
        gutter={10}
        containerStyle={{ bottom: 24, right: 24 }}
        toastOptions={{
          duration: 3200,
          className: "toast",
          success: { iconTheme: { primary: "#75d79a", secondary: "#151515" } },
          error: { iconTheme: { primary: "#ff8989", secondary: "#151515" } },
        }}
      />
    </Tooltip.Provider>
  );
}
createRoot(document.getElementById("app")!).render(<App />);
