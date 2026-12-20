import { Fragment, useState } from "react";
import {
  Confirm,
  Empty,
  Loading,
  PageHead,
  ProgramIcon,
  Segments,
  fileName,
  usePages,
} from "../components/common";
import { Button } from "../components/ui/button";
import { Dialog } from "../components/ui/dialog";
import { Icon } from "../icons";
import { usePrograms, type Entry } from "../bridge";
import {
  Afterwards,
  CatchFacts,
  Decision,
  FatePill,
  FolderButton,
} from "./catch";
import type { ViewProps } from "./index";

type Tab = "events" | "quarantine" | "trusted";

function dayOf(at: number) {
  const day = new Date(at * 1000);
  const today = new Date();
  const yesterday = new Date(today);
  yesterday.setDate(today.getDate() - 1);
  if (day.toDateString() === today.toDateString()) return "Today";
  if (day.toDateString() === yesterday.toDateString()) return "Yesterday";
  return day.toLocaleDateString("en", {
    weekday: "long",
    day: "numeric",
    month: "long",
  });
}
const timeOf = (at: number) =>
  new Date(at * 1000).toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
  });

export function History({ s, actions }: ViewProps) {
  const [tab, setTab] = useState<Tab>("events");
  const [openId, setOpenId] = useState<number | null>(null);
  const history = s.history ?? [];
  const trusted = s.trusted ?? [];
  const held = history.filter((e) => e.held);
  const entries = tab === "quarantine" ? held : history;
  const events = usePages(entries, 8, tab);
  const programs = usePages(trusted, 8, tab);
  const programOf = usePrograms([
    ...history.map((e) => e.path),
    ...trusted.map((t) => t.path),
  ]);
  const opened = history.find((e) => e.id === openId);
  const clearable = history.some((e) => !e.held && e.fate !== "waiting");
  if (!s.history) return <Loading>Loading history</Loading>;
  return (
    <>
      <PageHead
        title="History"
        tools={
          clearable && (
            <Confirm
              danger
              title="Clear the history?"
              label="Clear history"
              description="Decided events are removed. Programs waiting for you, in quarantine or trusted stay as they are."
              onConfirm={() =>
                void actions.send(
                  "clear",
                  { type: "clear_history" },
                  "History cleared",
                )
              }
            >
              <Button
                variant="outline"
                className="trash"
                disabled={actions.busy("clear")}
              >
                <Icon name="trash" />
                Clear history
              </Button>
            </Confirm>
          )
        }
      />
      <div className="toolbar">
        <Segments
          label="What to show"
          value={tab}
          onChange={setTab}
          options={[
            { id: "events", title: "Events", count: history.length },
            { id: "quarantine", title: "Quarantine", count: held.length },
            { id: "trusted", title: "Trusted", count: trusted.length },
          ]}
        />
      </div>
      <div className="card log">
        {tab === "trusted" ? (
          trusted.length ? (
            <>
              {trusted.length > 1 && (
                <div className="row-actions" style={{ padding: "8px 16px", display: "flex", justifyContent: "flex-end" }}>
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={actions.busy("trust:all")}
                    onClick={() =>
                      void actions.send(
                        "trust:all",
                        { type: "revoke_all_trust" },
                        "All trust revoked",
                      )
                    }
                  >
                    Revoke all
                  </Button>
                </div>
              )}
              <ul className="rows">
              {programs.shown.map((program) => (
                <li key={program.path + program.sha256}>
                  <ProgramIcon src={programOf(program.path).icon} />
                  <div className="wording">
                    <strong>
                      {programOf(program.path).title || fileName(program.path)}
                    </strong>
                    <p title={program.path}>{program.path}</p>
                    <small>{program.detail}</small>
                  </div>
                  <Button
                    variant="outline"
                    size="sm"
                    aria-label={`Stop trusting ${fileName(program.path)}`}
                    disabled={actions.busy("trust:" + program.path)}
                    onClick={() =>
                      void actions.send(
                        "trust:" + program.path,
                        {
                          type: "revoke_trust",
                          path: program.path,
                          sha256: program.sha256 || undefined,
                        },
                        "No longer trusted",
                      )
                    }
                  >
                    Stop trusting
                  </Button>
                </li>
              ))}
              </ul>
            </>
          ) : (
            <Empty icon="trust" title="No trusted programs">
              A program you choose to trust is never stopped again.
            </Empty>
          )
        ) : events.shown.length ? (
          <ul className="rows">
            {events.shown.map((entry, i) => {
              const day = dayOf(entry.at);
              const before = events.shown[i - 1];
              return (
                <Fragment key={entry.id}>
                  {(!before || dayOf(before.at) !== day) && (
                    <li className="day">{day}</li>
                  )}
                  <li>
                    <ProgramIcon src={programOf(entry.path).icon} />
                    <div className="wording">
                      <button
                        className="cover"
                        onClick={() => setOpenId(entry.id)}
                      >
                        {entry.process}
                      </button>
                      <p>{entry.what}</p>
                    </div>
                    <time>{timeOf(entry.at)}</time>
                    <FatePill entry={entry} />
                    <div className="tools">
                      {entry.fate === "waiting" ? (
                        <Button
                          variant="outline"
                          size="sm"
                          aria-label={`Decide about ${entry.process}`}
                          onClick={() => setOpenId(entry.id)}
                        >
                          Decide
                        </Button>
                      ) : (
                        <Afterwards entry={entry} actions={actions} />
                      )}
                    </div>
                  </li>
                </Fragment>
              );
            })}
          </ul>
        ) : tab === "quarantine" ? (
          <Empty icon="lock" title="Quarantine is empty" />
        ) : (
          <Empty icon="history" title="Nothing has opened a bait" />
        )}
        {(tab === "trusted" ? programs.pager : events.pager) && (
          <footer>{tab === "trusted" ? programs.pager : events.pager}</footer>
        )}
      </div>
      <EntrySheet
        entry={opened}
        icon={programOf(opened?.path ?? "").icon}
        onClose={() => setOpenId(null)}
        actions={actions}
      />
    </>
  );
}

function EntrySheet({
  entry,
  icon,
  onClose,
  actions,
}: Pick<ViewProps, "actions"> & {
  entry?: Entry;
  icon: string;
  onClose: () => void;
}) {
  return (
    <Dialog
      sheet
      open={!!entry}
      onClose={onClose}
      title={entry?.process ?? ""}
      lead={<ProgramIcon src={icon} />}
      footer={
        entry &&
        (entry.fate === "waiting" ? (
          <Decision entry={entry} actions={actions} />
        ) : (
          entry.path &&
          entry.fate !== "quarantined" && <FolderButton path={entry.path} />
        ))
      }
    >
      {entry && (
        <>
          <div className="sheet-switch">
            <FatePill entry={entry} />
          </div>
          <CatchFacts entry={entry} />
        </>
      )}
    </Dialog>
  );
}
