import { useState } from "react";
import {
  Confirm,
  Empty,
  Facts,
  Find,
  Loading,
  PageHead,
  Pill,
  Segments,
  matches,
} from "../components/common";
import { Button } from "../components/ui/button";
import { Dialog } from "../components/ui/dialog";
import { Switch } from "../components/ui/switch";
import { Icon, type IconName } from "../icons";
import { logos } from "../logos";
import type { Actions, Bait, BaitKind, Tone } from "../bridge";
import { FolderButton } from "./catch";
import type { ViewProps } from "./index";

const kinds: Record<BaitKind, [string, IconName]> = {
  browsers: ["Browsers", "global"],
  wallets: ["Wallets", "wallet"],
  files: ["Files", "file"],
  apps: ["Apps", "apps"],
  credentials: ["Keys", "key"],
};

function stateOf(bait: Bait): [string, Tone] {
  if (bait.changed) return ["Changed", "bad"];
  if (bait.planted) return ["On", "good"];
  if (bait.reason) return ["Cannot be placed", "warn"];
  return bait.enabled ? ["Placing", "neutral"] : ["Off", "neutral"];
}

export function Baits({ s, actions }: ViewProps) {
  const [kind, setKind] = useState<BaitKind | "all">("all");
  const [query, setQuery] = useState("");
  const [openId, setOpenId] = useState("");
  const baits = s.baits;
  if (!baits) return <Loading>Getting the baits ready</Loading>;

  const placed = baits.filter((b) => b.planted && !b.changed).length;
  const shown = baits.filter(
    (b) =>
      (kind === "all" || b.kind === kind) && matches(query, b.title, b.blurb),
  );
  const opened = baits.find((b) => b.id === openId);
  const setAll = (enabled: boolean) =>
    void actions.send(
      "all-baits",
      { type: "set_all_baits_enabled", enabled },
      enabled ? "Baits are on" : "All baits are off",
    );
  const checking = actions.busy("check");
  return (
    <>
      <PageHead
        title="Baits"
        tools={
          <>
            <Button
              variant="outline"
              disabled={checking}
              onClick={() =>
                void actions.send(
                  "check",
                  { type: "check_baits" },
                  "Bait check complete",
                )
              }
            >
              <Icon name="refresh" className={checking ? "spin" : ""} />
              {checking ? "Checking" : "Check now"}
            </Button>
            {placed ? (
              <Confirm
                title="Turn all baits off?"
                label="Turn all off"
                description="Carbon removes every fake file it placed. A thief would go unnoticed until you turn them on again."
                onConfirm={() => setAll(false)}
              >
                <Button variant="outline" disabled={actions.busy("all-baits")}>
                  Turn all off
                </Button>
              </Confirm>
            ) : (
              <Button
                disabled={actions.busy("all-baits")}
                onClick={() => setAll(true)}
              >
                Turn all on
              </Button>
            )}
          </>
        }
      >
        Fake logins only a thief would open. {s.baits_checked}.
      </PageHead>
      <div className="toolbar">
        <Segments
          label="Kind of bait"
          value={kind}
          onChange={setKind}
          options={[
            { id: "all", title: "All" },
            ...(Object.keys(kinds) as BaitKind[]).map((id) => ({
              id,
              title: kinds[id][0],
            })),
          ]}
        />
        <Find value={query} onChange={setQuery} label="Search baits" />
      </div>
      {shown.length ? (
        <div className="baits">
          {shown.map((bait) => (
            <BaitCard
              key={bait.id}
              bait={bait}
              actions={actions}
              onOpen={() => setOpenId(bait.id)}
            />
          ))}
        </div>
      ) : (
        <Empty icon="search" title="No bait matches" />
      )}
      <Dialog
        sheet
        open={!!opened}
        onClose={() => setOpenId("")}
        title={opened?.title ?? ""}
        lead={opened && <BaitLogo bait={opened} />}
        footer={
          opened && (
            <>
              {opened.location && <FolderButton path={opened.location} />}
              {opened.planted && (
                <Button
                  variant={opened.changed ? "default" : "outline"}
                  disabled={actions.busy("replant:" + opened.id)}
                  onClick={() =>
                    void actions.send(
                      "replant:" + opened.id,
                      { type: "replant_bait", id: opened.id },
                      "Bait placed again",
                    )
                  }
                >
                  <Icon name="refresh" />
                  Place again
                </Button>
              )}
            </>
          )
        }
      >
        {opened && (
          <>
            <div className="sheet-switch">
              <Pill tone={stateOf(opened)[1]}>{stateOf(opened)[0]}</Pill>
              <BaitSwitch bait={opened} actions={actions} />
            </div>
            <Facts
              items={[
                ["What it is", opened.blurb],
                ["Where", opened.location && <code>{opened.location}</code>],
                ["Why it is not placed", opened.reason],
                ["Good to know", opened.warning],
              ]}
            />
          </>
        )}
      </Dialog>
    </>
  );
}

function BaitLogo({ bait }: { bait: Bait }) {
  const logo = logos[bait.id];
  return (
    <span className="tile">
      {logo ? (
        <img src={logo} alt="" />
      ) : (
        <Icon name={bait.id === "ssh-key" ? "key" : kinds[bait.kind][1]} />
      )}
    </span>
  );
}

function BaitCard({
  bait,
  actions,
  onOpen,
}: {
  bait: Bait;
  actions: Actions;
  onOpen: () => void;
}) {
  const [state, tone] = stateOf(bait);
  return (
    <article className={"card bait" + (bait.planted ? "" : " off")}>
      <div>
        <BaitLogo bait={bait} />
        <BaitSwitch bait={bait} actions={actions} />
      </div>
      <button className="cover" onClick={onOpen}>
        {bait.title}
      </button>
      <p>{bait.reason || bait.blurb}</p>
      {(bait.changed || bait.reason) && <Pill tone={tone}>{state}</Pill>}
    </article>
  );
}

function BaitSwitch({ bait, actions }: { bait: Bait; actions: Actions }) {
  const set = (enabled: boolean) =>
    void actions.send(
      "bait:" + bait.id,
      { type: "set_bait_enabled", id: bait.id, enabled },
      `${bait.title} is ${enabled ? "on" : "off"}`,
    );
  const control = (
    <Switch
      aria-label={bait.title}
      checked={bait.enabled}
      disabled={!bait.enabled && !!bait.reason}
      onCheckedChange={bait.warning && !bait.enabled ? undefined : set}
    />
  );
  return bait.warning && !bait.enabled ? (
    <Confirm
      title={`Turn on ${bait.title}?`}
      label="Turn on"
      description={bait.warning}
      onConfirm={() => set(true)}
    >
      {control}
    </Confirm>
  ) : (
    control
  );
}
