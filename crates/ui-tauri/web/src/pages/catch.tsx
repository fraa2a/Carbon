import { Confirm, Facts, Pill } from "../components/common";
import { Button } from "../components/ui/button";
import { Icon } from "../icons";
import {
  showInFolder,
  type Actions,
  type CatchAction,
  type Entry,
  type Fate,
  type Tone,
} from "../bridge";

const fates: Record<Fate, [string, Tone]> = {
  waiting: ["Needs your decision", "bad"],
  quarantined: ["In quarantine", "warn"],
  closed: ["Closed", "neutral"],
  trusted: ["Trusted", "good"],
  allowed: ["Let run once", "neutral"],
};

export function FatePill({ entry }: { entry: Entry }) {
  const [label, tone] = fates[entry.fate];
  return <Pill tone={tone}>{label}</Pill>;
}

export function CatchFacts({ entry }: { entry: Entry }) {
  const signature = entry.signed
    ? "Signed by its maker"
    : "Not signed, so nobody vouches for it";
  return (
    <Facts
      items={[
        ["What it did", `${entry.what}, ${entry.ago}`],
        ["What Carbon did", entry.done],
        ["File", entry.path && <code>{entry.path}</code>],
        ["Signature", entry.signed === null ? "" : signature],
        ["Origin", entry.downloaded && "Downloaded from the internet"],
        ["Started by", entry.parent],
        ["Command", entry.cmdline && <code>{entry.cmdline}</code>],
        ["Fingerprint", entry.hash && <code>{entry.hash}</code>],
        ["Data at risk", entry.explanation?.data_at_risk],
        ["Recommended", entry.explanation?.recommended_next],
        [
          "Timeline",
          entry.explanation?.timeline?.length
            ? entry.explanation.timeline.join(" -> ")
            : "",
        ],
        ["Note", entry.note],
      ]}
    />
  );
}

/** The answers to a program that is frozen and waiting. */
export function Decision({
  entry,
  actions,
}: {
  entry: Entry;
  actions: Actions;
}) {
  const key = "catch:" + entry.id;
  const busy = actions.busy(key);
  const decide = (action: CatchAction, done: string) =>
    void actions.send(
      key,
      { type: "resolve_catch", id: entry.id, action },
      done,
    );
  return (
    <>
      {!entry.shared && (
        <Confirm
          danger
          title={`Quarantine ${entry.process}?`}
          label="Close and quarantine"
          description="Carbon closes the program and locks its file away, so it cannot run again. Unsaved work in it is lost. You can restore the file from History."
          onConfirm={() => decide("remove", "Moved to quarantine")}
        >
          <Button variant="destructive" disabled={busy}>
            Quarantine
          </Button>
        </Confirm>
      )}
      <Confirm
        danger
        title={`Close ${entry.process}?`}
        label="Close program"
        description="Carbon closes the program and leaves its file where it is. Unsaved work in it is lost."
        onConfirm={() => decide("kill", "Program closed")}
      >
        <Button
          variant={entry.shared ? "destructive" : "outline"}
          disabled={busy}
        >
          Close
        </Button>
      </Confirm>
      <Confirm
        title={`Let ${entry.process} run once?`}
        label="Let it run"
        description="It starts moving again and gets its internet back, but Carbon does not trust it. If it opens a bait again, it is caught again."
        onConfirm={() => decide("unfreeze_once", "Running again, not trusted")}
      >
        <Button variant="outline" disabled={busy}>
          Let run once
        </Button>
      </Confirm>
      <Confirm
        title={`Trust ${entry.process}?`}
        label="Trust this program"
        description="Only for a program you know. Carbon never stops this file again, until the file changes."
        onConfirm={() => decide("allow", "Program trusted")}
      >
        <Button variant="outline" disabled={busy}>
          Trust
        </Button>
      </Confirm>
    </>
  );
}

/** What can still be done about a decided catch, for its row in History. */
export function Afterwards({
  entry,
  actions,
}: {
  entry: Entry;
  actions: Actions;
}) {
  const key = "catch:" + entry.id;
  const busy = actions.busy(key);
  const quarantined = entry.fate === "quarantined";
  if (!entry.held)
    return (
      <button
        className="icon-button trash"
        aria-label={`Remove ${entry.process} from history`}
        title="Remove from history"
        disabled={busy}
        onClick={() =>
          void actions.send(
            key,
            { type: "forget_catch", id: entry.id },
            "Removed from history",
          )
        }
      >
        <Icon name="trash" />
      </button>
    );
  return (
    <>
      <Confirm
        title={`Restore ${entry.process}?`}
        label="Restore and trust"
        description={
          quarantined
            ? "Its file goes back where it was, with internet, and Carbon trusts it from now on."
            : "It gets its internet back, and Carbon trusts it from now on."
        }
        onConfirm={() =>
          void actions.send(
            key,
            { type: "resolve_catch", id: entry.id, action: "allow" },
            "Program restored",
          )
        }
      >
        <Button variant="outline" size="sm" disabled={busy}>
          Restore
        </Button>
      </Confirm>
      {quarantined && (
        <Confirm
          danger
          title={`Delete ${entry.process} for good?`}
          label="Delete for good"
          description="The file is deleted from quarantine and cannot be restored."
          onConfirm={() =>
            void actions.send(
              key,
              { type: "delete_quarantined", id: entry.id },
              "File deleted",
            )
          }
        >
          <button
            className="icon-button trash"
            aria-label={`Delete ${entry.process} for good`}
            title="Delete for good"
            disabled={busy}
          >
            <Icon name="trash" />
          </button>
        </Confirm>
      )}
    </>
  );
}

export function FolderButton({ path }: { path: string }) {
  return (
    <Button variant="outline" onClick={() => void showInFolder(path)}>
      <Icon name="folder" />
      Show in folder
    </Button>
  );
}
