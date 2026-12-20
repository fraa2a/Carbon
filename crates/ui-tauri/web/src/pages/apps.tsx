import { useState } from "react";
import {
  Empty,
  Facts,
  Find,
  Loading,
  PageHead,
  ProgramIcon,
  Segments,
  matches,
  usePages,
} from "../components/common";
import { Dialog } from "../components/ui/dialog";
import { Switch } from "../components/ui/switch";
import { Icon } from "../icons";
import { usePrograms, type Actions, type AppRow } from "../bridge";
import { FolderButton } from "./catch";
import type { ViewProps } from "./index";

type Tab = "online" | "recent" | "blocked";
const tabs: Record<Tab, (app: AppRow) => boolean> = {
  online: (app) => app.online,
  recent: (app) => !app.online && !app.blocked,
  blocked: (app) => app.blocked,
};
const nothing: Record<Tab, string> = {
  online: "No app is online right now",
  recent: "No app went offline lately",
  blocked: "No app is blocked",
};

export function Apps({ s, actions }: ViewProps) {
  const [tab, setTab] = useState<Tab>("online");
  const [query, setQuery] = useState("");
  const [windows, setWindows] = useState(false);
  const [openPath, setOpenPath] = useState<string | null>(null);
  // Parts of Windows without a file have an empty path, so only null is closed.
  const apps = s.apps ?? [];
  const programOf = usePrograms(apps.map((app) => app.path));
  const titleOf = (app: AppRow) => programOf(app.path).title || app.name;

  // A blocked Windows program always shows, so it can be given back.
  const visible = apps.filter((app) => windows || !app.windows || app.blocked);
  const found = visible
    .filter((app) =>
      matches(query, titleOf(app), app.name, app.path, ...app.hosts),
    )
    .sort((a, b) => titleOf(a).localeCompare(titleOf(b)));
  const listed = found.filter(tabs[tab]);
  const { shown, pager } = usePages(listed, 7, tab + query + windows);
  const opened = apps.find((app) => app.path === openPath);
  if (!s.apps) return <Loading>Looking at the apps on this PC</Loading>;
  return (
    <>
      <PageHead title="Apps">
        Switch an app's internet off and it cannot send anything out.
      </PageHead>
      <div className="toolbar">
        <Segments
          label="Which apps"
          value={tab}
          onChange={setTab}
          options={(["online", "recent", "blocked"] as const).map((id) => ({
            id,
            title: {
              online: "Online now",
              recent: "Recent",
              blocked: "Blocked",
            }[id],
            count: found.filter(tabs[id]).length,
          }))}
        />
        <Find value={query} onChange={setQuery} label="Search apps or sites" />
      </div>
      <div className="card table">
        <header>
          <span>App</span>
          <span>Talks to</span>
          <span>Internet</span>
        </header>
        {shown.length ? (
          <ul>
            {shown.map((app) => (
              <li key={app.path}>
                <ProgramIcon src={programOf(app.path).icon} />
                <div className="wording">
                  <button
                    className="cover"
                    onClick={() => setOpenPath(app.path)}
                  >
                    {titleOf(app)}
                  </button>
                  <p>{tab === "online" ? app.name : app.status}</p>
                </div>
                <p className="hosts">
                  {app.hosts[0] ?? "Not known"}
                  {app.hosts.length > 1 && ` and ${app.hosts.length - 1} more`}
                </p>
                <InternetSwitch
                  app={app}
                  title={titleOf(app)}
                  actions={actions}
                />
              </li>
            ))}
          </ul>
        ) : (
          <Empty
            icon={query ? "search" : "apps"}
            title={query ? "No app matches" : nothing[tab]}
          />
        )}
        <footer>
          <label>
            <Switch checked={windows} onCheckedChange={setWindows} />
            Show parts of Windows
          </label>
          {pager}
        </footer>
      </div>
      <Dialog
        sheet
        open={!!opened}
        onClose={() => setOpenPath(null)}
        title={opened ? titleOf(opened) : ""}
        lead={opened && <ProgramIcon src={programOf(opened.path).icon} />}
        footer={opened?.path && <FolderButton path={opened.path} />}
      >
        {opened && (
          <>
            <div className="sheet-switch">
              <span>Internet</span>
              <InternetSwitch
                app={opened}
                title={titleOf(opened)}
                actions={actions}
              />
            </div>
            <Facts
              items={[
                [
                  "Now",
                  opened.connections
                    ? `${opened.status}, ${opened.connections} open ${opened.connections === 1 ? "connection" : "connections"}`
                    : opened.status,
                ],
                [
                  "Incoming",
                  opened.listening && "Accepts connections from other devices",
                ],
                ["File", opened.path && <code>{opened.path}</code>],
                ["Good to know", opened.note],
                [
                  "Sites it talked to",
                  opened.hosts.length > 0 && (
                    <ul className="sites">
                      {opened.hosts.map((host) => (
                        <li key={host}>{host}</li>
                      ))}
                    </ul>
                  ),
                ],
              ]}
            />
          </>
        )}
      </Dialog>
    </>
  );
}

function InternetSwitch({
  app,
  title,
  actions,
}: {
  app: AppRow;
  title: string;
  actions: Actions;
}) {
  if (!app.can_block && !app.blocked)
    return (
      <span
        className="locked"
        title={app.note || `${app.name} cannot be blocked`}
      >
        <Icon name="lock" />
        Always on
      </span>
    );
  return (
    <Switch
      aria-label={`Internet for ${title}`}
      checked={!app.blocked}
      onCheckedChange={(on) =>
        void actions.send(
          "app:" + app.path,
          { type: "set_app_blocked", path: app.path, blocked: !on },
          on ? `${title} is back online` : `${title} is cut off the internet`,
        )
      }
    />
  );
}
