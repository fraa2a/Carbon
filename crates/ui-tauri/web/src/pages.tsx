import { useEffect, useState } from "react";
import {
  ArrowUpRight,
  History as HistoryIcon,
  ShieldAlert,
  Eye,
  Layers3,
  Globe2,
  Network,
  Radio,
  CircleDot,
  ShieldOff,
  FolderOpen,
  Link2,
  Settings2,
  Power,
} from "lucide-react";
import toast from "react-hot-toast";
import { desktop, errorToast, type Actions, type Snapshot } from "./bridge";
import { Button } from "./components/ui/button";
import { Switch } from "./components/ui/switch";
import {
  Signal,
  Panel,
  Row,
  Find,
  Empty,
  Confirm,
  Decision,
  useFilter,
} from "./components/common";
export type Page =
  "Overview" | "Baits" | "Network" | "Apps" | "History" | "Settings";
type Props = { s: Snapshot; actions: Actions; go: (page: Page) => void };
function ModuleChecks({ s }: { s: Snapshot }) {
  const icons: Record<string, typeof Globe2> = {
    link: Link2,
    guard: Eye,
    baits: Layers3,
    shield: Globe2,
    apps: Network,
  };
  if (!s.modules.length) return null;
  return (
    <Panel
      title="Service checks"
      aside={
        <span>
          {s.modules.filter((m) => m.tone === "good").length} /{" "}
          {s.modules.length} running
        </span>
      }
    >
      {s.modules.map((m) => {
        const Icon = icons[m.id] || Radio;
        return (
          <Row
            key={m.id}
            icon={<Icon />}
            title={m.id === "guard" ? "Guard" : m.name}
            description={m.state}
            tools={
              <Signal tone={m.tone}>
                {
                  {
                    good: "Running",
                    bad: "Failed",
                    warn: "Check",
                    neutral: "Idle",
                  }[m.tone]
                }
              </Signal>
            }
          />
        );
      })}
    </Panel>
  );
}
function Overview({ s, actions, go }: Props) {
  // Never reuse activity or controls from an earlier privileged snapshot.
  const available = s.service_tone === "good" && !s.read_only;
  const alert = available ? s.catch_alert : null;
  const current = s.history?.find((h) => h.id === alert?.id && h.waiting);
  const recent = available
    ? s.history?.filter((h) => h.id !== current?.id).slice(0, 5)
    : null;
  const pending = s.review_needed || s.waiting > 0;
  return (
    <>
      <section
        className={"protection " + s.tone}
        aria-label="Protection status"
      >
        <img src="./carbon.png" alt="" />
        <div>
          <h2 aria-live="polite">{s.headline}</h2>
          <p>{s.detail}</p>
        </div>
      </section>

      {alert && (
        <section role="alert" className="callout bad">
          <ShieldAlert />
          <div>
            <h2>{alert.title}</h2>
            <p>{alert.detail}</p>
            {current?.path && <code>{current.path}</code>}
            <div className="actions">
              {current && (
                <Decision key={current.id} actions={actions} entry={current} />
              )}
              {s.waiting > 1 && (
                <Button variant="ghost" size="sm" onClick={() => go("History")}>
                  Review all ({s.waiting})
                </Button>
              )}
            </div>
          </div>
        </section>
      )}
      {available && pending && !alert && (
        <p role="status">
          A decision is pending. Waiting for the event details.
        </p>
      )}
      {available && s.alert && (
        <section role="alert" className="callout warn">
          <ShieldAlert />
          <div>
            <h2>{s.alert.title}</h2>
            <p>{s.alert.detail}</p>
            <Button variant="outline" size="sm" onClick={() => go("Baits")}>
              Inspect baits
            </Button>
          </div>
        </section>
      )}
      {available && (
        <section className="detections" aria-labelledby="detection-heading">
          <div className="section-line">
            <h2 id="detection-heading">Recent detections</h2>
            <Button variant="ghost" size="sm" onClick={() => go("History")}>
              View history <ArrowUpRight />
            </Button>
          </div>
          {!recent ? (
            <p role="status">Loading detection history…</p>
          ) : !recent.length ? (
            <div className="quiet">
              <HistoryIcon />
              <div>
                <h3>
                  {alert || pending
                    ? "No other detections"
                    : "No detections recorded"}
                </h3>
                <p>
                  Unexpected access to a decoy file appears here for review.
                </p>
              </div>
            </div>
          ) : (
            <ul>
              {recent.map((item) => (
                <li key={item.id}>
                  <button className="incident" onClick={() => go("History")}>
                    <span>
                      <strong>{item.process}</strong>
                      <small>{item.what}</small>
                    </span>
                    <Signal tone={item.tone}>{item.state}</Signal>
                    <ArrowUpRight />
                  </button>
                </li>
              ))}
            </ul>
          )}
          {s.shield && (
            <button className="network-line" onClick={() => go("Network")}>
              <Globe2 />
              <span>DNS requests blocked today</span>
              <strong>{s.shield.blocked}</strong>
              <ArrowUpRight />
            </button>
          )}
        </section>
      )}
    </>
  );
}

function Baits({ s, actions }: Props) {
  const { matches, query, setQuery } = useFilter();
  if (!s.baits) return <Empty>Waiting for the bait catalog.</Empty>;
  const groups: Record<string, typeof s.baits> = {};
  let category = "Other";
  for (const b of s.baits) {
    if (b.section) category = b.section;
    if (matches(category, b.title, b.location, b.blurb))
      (groups[category] ??= []).push(b);
  }
  return (
    <>
      {!s.watching && (
        <div role="alert" className="callout warn">
          <ShieldOff />
          Live monitoring is unavailable. Files in place are not proof that
          Guard is watching.
        </div>
      )}
      <div className="toolbar">
        <Find value={query} onChange={setQuery} label="Find a bait" />
        <span>{s.round?.when}</span>
      </div>
      {!Object.keys(groups).length && <Empty>No matching baits.</Empty>}
      {Object.entries(groups).map(([category, items]) => (
        <Panel
          key={category}
          title={category}
          aside={<span>{items.length}</span>}
        >
          {items.map((b) => {
            const key = "bait:" + b.id;
            const toggle = () =>
              actions.send(
                key,
                { type: "set_bait_enabled", id: b.id, enabled: !b.enabled },
                "Bait settings updated",
              );
            return (
              <Row
                key={b.id}
                title={b.title}
                description={b.blurb}
                tools={
                  <>
                    <Signal tone={b.tone}>{b.state}</Signal>
                    {b.changed && (
                      <Confirm
                        title={"Replant " + b.title + "?"}
                        description="Replanting replaces the changed bait. Review the existing file first."
                        label="Replant"
                        onConfirm={() =>
                          actions.send(
                            key,
                            { type: "replant_bait", id: b.id },
                            "Bait checked",
                          )
                        }
                      >
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={actions.busy(key)}
                        >
                          Replant
                        </Button>
                      </Confirm>
                    )}
                    {!b.enabled && b.warning ? (
                      <Confirm
                        title={"Add " + b.title + "?"}
                        description={b.warning}
                        label="Add bait"
                        onConfirm={toggle}
                      >
                        <Button
                          variant="outline"
                          disabled={actions.busy(key)}
                          size="sm"
                        >
                          Add bait
                        </Button>
                      </Confirm>
                    ) : (
                      <Switch
                        aria-label={b.title}
                        checked={b.enabled}
                        disabled={actions.busy(key)}
                        onCheckedChange={toggle}
                      />
                    )}
                  </>
                }
              >
                {b.location && <code>{b.location}</code>}
              </Row>
            );
          })}
        </Panel>
      ))}
    </>
  );
}
function NetworkPage({ s, actions }: Props) {
  const sh = s.shield;
  if (!sh) return <Empty>Waiting for the network service.</Empty>;
  return (
    <>
      <Panel>
        <Row
          icon={<Globe2 />}
          title="DNS filtering"
          description={sh.state}
          tools={
            <>
              <Signal tone={sh.tone}>
                {sh.tone === "good"
                  ? "On"
                  : sh.tone === "bad"
                    ? "Error"
                    : sh.tone === "warn"
                      ? "Limited"
                      : "Off"}
              </Signal>
              <Switch
                aria-label="DNS filtering"
                checked={sh.on}
                disabled={actions.busy("dns")}
                onCheckedChange={(enabled) =>
                  actions.send(
                    "dns",
                    { type: "set_shield_enabled", enabled },
                    "Network settings updated",
                  )
                }
              />
            </>
          }
        />
      </Panel>
      <Panel
        title="Blocked requests"
        aside={
          <span>
            {sh.blocked} of {sh.lookups} today
          </span>
        }
      >
        {!sh.recent.length && <Empty>No recent blocked sites.</Empty>}
        {sh.recent.map((site) => (
          <Row
            key={site.domain}
            title={site.domain}
            description={site.detail}
            tools={
              <Confirm
                title={"Allow " + site.domain + "?"}
                description="This changes DNS filtering for this domain and its subdomains on this computer."
                label="Allow site"
                onConfirm={() =>
                  actions.send(
                    "site:" + site.domain,
                    {
                      type: "set_site_allowed",
                      domain: site.domain,
                      allowed: true,
                    },
                    "Site settings updated",
                  )
                }
              >
                <Button
                  size="sm"
                  variant="outline"
                  disabled={actions.busy("site:" + site.domain)}
                >
                  Allow site
                </Button>
              </Confirm>
            }
          />
        ))}
      </Panel>
      <Panel title="Filter lists">
        {sh.lists.map((l) => (
          <Row
            key={l.id}
            title={l.title}
            description={l.blurb}
            tools={
              <Switch
                disabled={actions.busy("list:" + l.id)}
                aria-label={l.title}
                checked={l.enabled}
                onCheckedChange={(enabled) =>
                  actions.send(
                    "list:" + l.id,
                    { type: "set_shield_list", id: l.id, enabled },
                    "Filter list updated",
                  )
                }
              />
            }
          >
            {l.meta && <small>{l.meta}</small>}
          </Row>
        ))}
      </Panel>
      <Panel title="DNS provider">
        {sh.resolvers.map((r) => (
          <Row
            key={r.id}
            title={r.title}
            description={r.blurb}
            tools={
              r.chosen ? (
                <Signal tone="good">Selected</Signal>
              ) : (
                <Button
                  disabled={actions.busy("resolver")}
                  size="sm"
                  variant="outline"
                  aria-label={"Choose " + r.title}
                  onClick={() =>
                    actions.send(
                      "resolver",
                      { type: "set_shield_resolver", id: r.id },
                      "DNS provider updated",
                    )
                  }
                >
                  Choose
                </Button>
              )
            }
          />
        ))}
      </Panel>
      <Panel title="Allowed sites">
        {!sh.allowed.length && <Empty>No allowed sites.</Empty>}
        {sh.allowed.map((domain) => (
          <Row
            key={domain}
            title={domain}
            tools={
              <Button
                variant="outline"
                size="sm"
                disabled={actions.busy("site:" + domain)}
                onClick={() =>
                  actions.send(
                    "site:" + domain,
                    { type: "set_site_allowed", domain, allowed: false },
                    "Site settings updated",
                  )
                }
              >
                Remove from list
              </Button>
            }
          />
        ))}
      </Panel>
    </>
  );
}
function Apps({ s, actions }: Props) {
  const { matches, query, setQuery } = useFilter();
  if (!s.apps) return <Empty>Waiting for app activity.</Empty>;
  const apps = s.apps.filter((a) => matches(a.name, a.hosts, a.path));
  return (
    <>
      <div className="toolbar">
        <Find label="Find an app" value={query} onChange={setQuery} />
        <span>{s.apps.filter((a) => a.online).length} online</span>
      </div>
      <Panel>
        {!apps.length && (
          <Empty>{query ? "No matching apps." : "No app activity yet."}</Empty>
        )}
        {apps.map((a) => {
          const toggle = () =>
            actions.send(
              "app:" + a.path,
              { type: "set_app_blocked", path: a.path, blocked: !a.blocked },
              "App rule updated",
            );
          return (
            <Row
              key={a.path}
              title={a.name}
              description={a.detail}
              icon={
                <CircleDot
                  className={a.blocked ? "warn" : a.online ? "good" : "neutral"}
                />
              }
              tools={
                a.can_block &&
                (a.blocked ? (
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={actions.busy("app:" + a.path)}
                    onClick={toggle}
                  >
                    Restore access
                  </Button>
                ) : (
                  <Confirm
                    title={"Block " + a.name + "?"}
                    description="This changes network access for this program on this computer. An ongoing transfer could be interrupted."
                    onConfirm={toggle}
                    label="Block access"
                    danger
                  >
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={actions.busy("app:" + a.path)}
                    >
                      Block access
                    </Button>
                  </Confirm>
                ))
              }
            >
              {a.hosts && <small>{a.hosts}</small>}
              {a.path && <code>{a.path}</code>}
              {a.note && <p className="warn">{a.note}</p>}
            </Row>
          );
        })}
      </Panel>
    </>
  );
}

function History({ s, actions }: Props) {
  const { matches, query, setQuery } = useFilter();
  if (!s.history) return <Empty>Waiting for decision history.</Empty>;
  const items = s.history.filter((i) =>
    matches(i.process, i.path, i.state, i.what),
  );
  return (
    <>
      <div className="toolbar">
        <Find label="Search history" value={query} onChange={setQuery} />
        <span>{s.waiting} pending</span>
      </div>
      <Panel>
        {!items.length && (
          <Empty>
            {query ? "No matching entries." : "No programs have been reported."}
          </Empty>
        )}
        {items.map((i) => (
          <Row
            key={i.id}
            title={i.process}
            description={i.what}
            tools={<Decision entry={i} actions={actions} />}
          >
            {i.path && <code>{i.path}</code>}
            {i.note && <p className="warn">{i.note}</p>}
            <Signal tone={i.tone}>{i.state}</Signal>
          </Row>
        ))}
      </Panel>
    </>
  );
}
function Settings({ s }: Props) {
  const [settings, setSettings] = useState<{
    version: string;
    start_with_windows: boolean;
  }>();
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    desktop?.core
      .invoke<NonNullable<typeof settings>>("settings")
      .then(setSettings)
      .catch(errorToast);
  }, []);
  async function update(on: boolean) {
    if (!desktop || !settings || busy) return;
    setBusy(true);
    try {
      const actual = await desktop.core.invoke<boolean>(
        "set_start_with_windows",
        { on },
      );
      setSettings({ ...settings, start_with_windows: actual });
      if (actual !== on) throw Error("Windows did not apply the new setting.");
      toast.success("Startup settings saved");
    } catch (e) {
      errorToast(e);
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <Panel title="General">
        <Row
          title="Start with Windows"
          icon={<Power />}
          description="Open Carbon in the tray when you sign in. The service runs separately."
          tools={
            <Switch
              checked={settings?.start_with_windows ?? false}
              aria-label="Start with Windows"
              disabled={!settings || busy}
              onCheckedChange={update}
            />
          }
        />
      </Panel>
      <Panel title="About">
        <Row
          title={"Carbon " + (settings?.version ?? "")}
          description={s.service + " · GPL-3.0-or-later"}
          icon={<Settings2 />}
          tools={
            !s.read_only &&
            s.service_tone === "good" && (
              <Button
                size="sm"
                variant="outline"
                onClick={() =>
                  desktop?.core.invoke("open_logs").catch(errorToast)
                }
              >
                <FolderOpen />
                Open logs
              </Button>
            )
          }
        />
        <Row
          title="Session"
          description={
            s.service_tone !== "good"
              ? "Waiting for service access."
              : s.read_only
                ? "Health only. Exit from the tray, then open Carbon as administrator to manage the service."
                : "Administrator · management controls available."
          }
        />
      </Panel>
      <ModuleChecks s={s} />
    </>
  );
}
export const pages = {
  Overview,
  Baits,
  Network: NetworkPage,
  Apps,
  History,
  Settings,
};
