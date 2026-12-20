import { useEffect, useState } from "react";
import { Card, PageHead, Segments } from "../components/common";
import { Button } from "../components/ui/button";
import { Dialog } from "../components/ui/dialog";
import { Switch } from "../components/ui/switch";
import { Icon } from "../icons";
import { desktop, errorToast, type Actions, type Agents } from "../bridge";
import type { ViewProps } from "./index";

type Preferences = { version: string; start_with_windows: boolean };

export function Settings({ s, actions, manage }: ViewProps) {
  const [saved, setSaved] = useState<Preferences | null>(null);
  useEffect(() => {
    desktop?.core
      .invoke<Preferences>("settings")
      .then(setSaved)
      .catch(errorToast);
  }, []);
  return (
    <>
      <PageHead title="Settings" />
      <Card title="General">
        <ul className="rows">
          <li>
            <div className="wording">
              <strong>Open Carbon with Windows</strong>
              <p>
                Only the tray icon. Protection starts with Windows either way.
              </p>
            </div>
            <Switch
              aria-label="Open Carbon with Windows"
              disabled={!saved}
              checked={saved?.start_with_windows ?? false}
              onCheckedChange={(on) =>
                void actions.run("startup", async () => {
                  const now = await desktop!.core.invoke<boolean>(
                    "set_start_with_windows",
                    { on },
                  );
                  setSaved((old) => old && { ...old, start_with_windows: now });
                })
              }
            />
          </li>
          <li>
            <div className="wording">
              <strong>Log files</strong>
              <p>What the Carbon service did, for when something goes wrong.</p>
            </div>
            <Button
              variant="outline"
              size="sm"
              onClick={() =>
                void actions.run("logs", () =>
                  desktop!.core.invoke("open_logs"),
                )
              }
            >
              <Icon name="folder" />
              Open logs
            </Button>
          </li>
          <Updates version={saved?.version} actions={actions} />
          {manage && s.agents && (
            <CodingAgents agents={s.agents} actions={actions} />
          )}
        </ul>
      </Card>
      {s.modules.length > 0 && (
        <Card title="What is running">
          <ul className="rows compact">
            {s.modules.map((module) => (
              <li key={module.id}>
                <Icon
                  name={module.tone === "good" ? "ok-bold" : "info-bold"}
                  className={"signal " + module.tone}
                />
                <strong className="wording">{module.name}</strong>
                <p>{module.state}</p>
              </li>
            ))}
          </ul>
        </Card>
      )}
      <p className="about">
        Carbon {saved?.version} · {s.service} · Icons by Solar, 480 Design, CC
        BY 4.0
      </p>
    </>
  );
}

function Updates({ version, actions }: { version?: string; actions: Actions }) {
  // Empty after a check that found nothing newer.
  const [newer, setNewer] = useState<string | null>(null);
  const [step, setStep] = useState<"" | "Checking" | "Downloading">("");
  const run = async (name: typeof step, job: () => Promise<unknown>) => {
    setStep(name);
    await actions.run("update", job);
    setStep("");
  };
  const check = () =>
    run("Checking", async () =>
      setNewer(
        (await desktop!.core.invoke<string | null>("check_update")) ?? "",
      ),
    );
  const install = () =>
    run("Downloading", () => desktop!.core.invoke("install_update"));
  return (
    <li>
      <div className="wording">
        <strong>Updates</strong>
        <p aria-live="polite">
          {newer
            ? `Carbon ${newer} is available. The installer opens once it is downloaded.`
            : newer === ""
              ? `Carbon ${version} is the latest version.`
              : `You have Carbon ${version ?? ""}.`}
        </p>
      </div>
      <Button
        variant={newer ? "default" : "outline"}
        size="sm"
        disabled={!!step}
        onClick={() => void (newer ? install() : check())}
      >
        <Icon name="refresh" className={step ? "spin" : ""} />
        {step || (newer ? `Install ${newer}` : "Check for updates")}
      </Button>
    </li>
  );
}

function CodingAgents({
  agents,
  actions,
}: {
  agents: Agents;
  actions: Actions;
}) {
  const [choosing, setChoosing] = useState(false);
  return (
    <li>
      <div className="wording">
        <strong>Let coding agents read baits</strong>
        <p>
          {agents.on
            ? "Agents such as Claude Code are not stopped when they open a bait."
            : "Off. Agents such as Claude Code are caught like any program."}
        </p>
      </div>
      <Button
        variant="outline"
        size="sm"
        className={agents.on ? "" : "invisible"}
        onClick={() => setChoosing(true)}
      >
        Choose agents
      </Button>
      <Switch
        aria-label="Let coding agents read baits"
        disabled={actions.busy("agents")}
        checked={agents.on}
        onCheckedChange={(enabled) =>
          void actions.send(
            "agents",
            { type: "set_agents_enabled", enabled },
            enabled
              ? "Coding agents may read baits"
              : "Coding agents are caught like any program",
          )
        }
      />
      <Dialog
        sheet
        open={choosing && agents.on}
        onClose={() => setChoosing(false)}
        title="Coding agents"
      >
        <ul className="rows">
          <li>
            <div className="wording">
              <strong>Wallets, browsers and password databases</strong>
              <p>
                {agents.strict
                  ? "An agent that opens these baits is still caught."
                  : "Agents may open these baits too."}
              </p>
            </div>
            <Segments
              label="Sensitive baits"
              value={agents.strict ? "strict" : "permissive"}
              onChange={(mode) =>
                void actions.send("agent-mode", {
                  type: "set_agent_mode",
                  mode,
                })
              }
              options={[
                { id: "strict", title: "Protected" },
                { id: "permissive", title: "Open" },
              ]}
            />
          </li>
          {agents.agents.map((agent) => (
            <li key={agent.id}>
              <div className="wording">
                <strong>{agent.name}</strong>
                <p title={agent.path}>{agent.status}</p>
              </div>
              <Switch
                aria-label={agent.name}
                checked={agent.enabled}
                onCheckedChange={(enabled) =>
                  void actions.send("agent:" + agent.id, {
                    type: "set_agent_enabled",
                    id: agent.id,
                    enabled,
                  })
                }
              />
            </li>
          ))}
          {agents.bypasses.map((bypass, i) => (
            <li key={i}>
              <div className="wording">
                <strong>{bypass.title}</strong>
                <p>{bypass.detail}</p>
              </div>
            </li>
          ))}
        </ul>
      </Dialog>
    </li>
  );
}
