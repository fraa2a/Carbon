import { useState, type ReactNode } from "react";
import { Card, Empty, Loading, ProgramIcon } from "../components/common";
import { Button } from "../components/ui/button";
import { Switch } from "../components/ui/switch";
import { Icon, type IconName } from "../icons";
import {
  desktop,
  usePrograms,
  type Entry,
  type Snapshot,
  type Tone,
} from "../bridge";
import { CatchFacts, Decision, FatePill } from "./catch";
import { TestDialog } from "./test";
import type { ViewProps } from "./index";

export function Overview(props: ViewProps) {
  const { s, manage } = props;
  return manage && s.catch_alert ? (
    <Review {...props} entry={s.catch_alert} />
  ) : (
    <Status {...props} />
  );
}

function Hero({ s, children }: { s: Snapshot; children?: ReactNode }) {
  return (
    <header className={"hero " + s.tone}>
      <img src="./carbon.png" alt="" />
      <div>
        <h1>{s.headline}</h1>
        <p>{s.detail}</p>
      </div>
      {children && <div className="tools">{children}</div>}
    </header>
  );
}

/** A caught program takes the whole page until the user decides. */
function Review({ s, actions, entry }: ViewProps & { entry: Entry }) {
  const program = usePrograms([entry.path])(entry.path);
  return (
    <>
      <Hero s={s} />
      <section className="card review" role="alert">
        <header>
          <ProgramIcon src={program.icon} />
          <div>
            <h2>{entry.process}</h2>
            {program.title && <p>Calls itself {program.title}</p>}
          </div>
          {s.waiting > 1 && <span>1 of {s.waiting} waiting</span>}
        </header>
        <CatchFacts entry={entry} />
        <footer>
          <Decision entry={entry} actions={actions} />
        </footer>
      </section>
    </>
  );
}

function Status({ s, actions, go, manage }: ViewProps) {
  const [testing, setTesting] = useState(false);
  const baitsOff = !!s.baits && !s.baits.some((b) => b.enabled);
  const sitesOff = !!s.shield && !s.shield.on;
  const turnOn = async () => {
    if (baitsOff)
      await actions.send("baits-on", {
        type: "set_all_baits_enabled",
        enabled: true,
      });
    if (sitesOff)
      await actions.send("sites-on", {
        type: "set_shield_enabled",
        enabled: true,
      });
  };
  return (
    <>
      <Hero s={s}>
        {manage && (baitsOff || sitesOff) && (
          <Button
            disabled={actions.busy("baits-on") || actions.busy("sites-on")}
            onClick={() => void turnOn()}
          >
            <Icon name="power" />
            Turn on protection
          </Button>
        )}
        {manage && !baitsOff && s.watching && (
          <Button
            variant={sitesOff ? "outline" : "default"}
            onClick={() => setTesting(true)}
          >
            <Icon name="test" />
            Test protection
          </Button>
        )}
        {s.read_only && <AdminButton actions={actions} />}
      </Hero>
      <div className="layers">
        {manage ? (
          <Layers s={s} actions={actions} go={go} manage={manage} />
        ) : (
          <HealthLayers s={s} />
        )}
        <Layer
          icon="antivirus"
          title="Antivirus"
          tone={s.av_on ? "good" : "warn"}
          text={s.av_line}
        />
      </div>
      <div className="panels">
        <Problems s={s} go={go} manage={manage} />
        {manage && <Stopped s={s} go={go} />}
      </div>
      <TestDialog open={testing} onClose={() => setTesting(false)} />
    </>
  );
}

function Layers({ s, actions, go }: ViewProps) {
  const placed = s.baits?.filter((b) => b.planted && !b.changed).length ?? 0;
  const watched = s.watching ? "watched live" : "not watched";
  return (
    <>
      <Layer
        icon="decoy"
        title="Baits"
        tone={placed ? (s.watching ? "good" : "bad") : "neutral"}
        text={
          placed
            ? `${placed} in place, ${watched}.`
            : s.baits
              ? "Off. A thief would go unnoticed."
              : "Getting ready."
        }
        tools={
          <Button variant="outline" size="sm" onClick={() => go("Baits")}>
            Manage
          </Button>
        }
      />
      <Layer
        icon="sites"
        title="Site blocker"
        tone={s.shield?.tone ?? "neutral"}
        text={
          s.shield
            ? s.shield.on
              ? `${s.shield.blocked_today} requests blocked today.`
              : "Off. Harmful sites can open."
            : "Getting ready."
        }
        tools={
          s.shield && (
            <Switch
              aria-label="Site blocker"
              checked={s.shield.on}
              onCheckedChange={(enabled) =>
                void actions.send("shield", {
                  type: "set_shield_enabled",
                  enabled,
                })
              }
            />
          )
        }
      />
    </>
  );
}

function Problems({ s, go, manage }: Omit<ViewProps, "actions">) {
  return (
    <Card title="Needs attention">
      {s.problems.length ? (
        <ul className="rows">
          {s.problems.map((problem) => (
            <li key={problem.title}>
              <Icon name="warning-bold" className={"signal " + problem.tone} />
              <div className="wording">
                <strong>{problem.title}</strong>
                <p title={problem.detail}>{problem.detail}</p>
              </div>
              {manage && (
                <Button
                  variant="outline"
                  size="sm"
                  aria-label={`Open ${problem.page}: ${problem.title}`}
                  onClick={() => go(problem.page)}
                >
                  Open
                </Button>
              )}
            </li>
          ))}
        </ul>
      ) : s.service_tone === "good" ? (
        <Empty icon="ok" title="No problems found" />
      ) : (
        <Empty icon="clock" title="Waiting for the Carbon service" />
      )}
    </Card>
  );
}

/** Programs Carbon shut down. The ones the user let run are not threats. */
function Stopped({ s, go }: Pick<ViewProps, "s" | "go">) {
  const stopped = (s.history ?? [])
    .filter((e) => e.fate === "quarantined" || e.fate === "closed")
    .slice(0, 4);
  const programOf = usePrograms(stopped.map((e) => e.path));
  return (
    <Card
      title="Stopped programs"
      aside={
        stopped.length > 0 && (
          <Button variant="outline" size="sm" onClick={() => go("History")}>
            View history
          </Button>
        )
      }
    >
      {!s.history ? (
        <Loading>Loading history</Loading>
      ) : stopped.length ? (
        <ul className="rows">
          {stopped.map((e) => (
            <li key={e.id}>
              <ProgramIcon src={programOf(e.path).icon} />
              <div className="wording">
                <strong>{e.process}</strong>
                <p>
                  {e.what}, {e.ago}
                </p>
              </div>
              <FatePill entry={e} />
            </li>
          ))}
        </ul>
      ) : (
        <Empty icon="decoy" title="No thief so far" />
      )}
    </Card>
  );
}

/** Without administrator rights the service only says what is running. */
function HealthLayers({ s }: { s: Snapshot }) {
  const layers: Array<[IconName, string, string]> = [
    ["decoy", "Baits", "baits"],
    ["sites", "Site blocker", "shield"],
  ];
  return layers.map(([icon, title, id]) => {
    const module = s.modules.find((m) => m.id === id);
    return (
      <Layer
        key={id}
        icon={icon}
        title={title}
        tone={module?.tone ?? "neutral"}
        text={module?.state ?? "Not known yet."}
      />
    );
  });
}

function Layer({
  icon,
  title,
  text,
  tone,
  tools,
}: {
  icon: IconName;
  title: string;
  text: string;
  tone: Tone;
  tools?: ReactNode;
}) {
  return (
    <section className="card layer">
      <div>
        <Icon name={icon} className={"signal " + tone} />
        {tools}
      </div>
      <h2>{title}</h2>
      <p>{text}</p>
    </section>
  );
}

export function AdminButton({ actions }: Pick<ViewProps, "actions">) {
  return (
    <Button
      disabled={actions.busy("admin")}
      onClick={() =>
        void actions.run("admin", () =>
          desktop!.core.invoke("restart_as_admin"),
        )
      }
    >
      <Icon name="lock" />
      Open as administrator
    </Button>
  );
}
