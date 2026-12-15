import { useState, type ReactNode } from "react";
import {
  CircleCheck,
  ShieldAlert,
  CircleDashed,
  AlertTriangle,
  Search,
} from "lucide-react";
import { Button } from "./ui/button";
import { Card } from "./ui/card";
import { Badge } from "./ui/badge";
import { Input } from "./ui/input";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "./ui/alert-dialog";
import type { Tone, Actions, Entry } from "../bridge";

export function Signal({
  tone,
  children,
}: {
  tone: Tone;
  children: ReactNode;
}) {
  const Icon = {
    good: CircleCheck,
    bad: ShieldAlert,
    warn: AlertTriangle,
    neutral: CircleDashed,
  }[tone];
  return (
    <Badge variant="outline" className={"signal " + tone}>
      <Icon aria-hidden />
      {children}
    </Badge>
  );
}
export function Panel({
  title,
  aside,
  children,
}: {
  title?: string;
  aside?: ReactNode;
  children: ReactNode;
}) {
  return (
    <Card className="panel">
      {title && (
        <div className="panel-title">
          <h2>{title}</h2>
          {aside}
        </div>
      )}
      {children}
    </Card>
  );
}
export function Row({
  title,
  description,
  children,
  tools,
  icon,
}: {
  title: string;
  description?: string;
  children?: ReactNode;
  tools?: ReactNode;
  icon?: ReactNode;
}) {
  return (
    <div className="row">
      {icon && <div className="row-icon">{icon}</div>}
      <div className="row-wording">
        <h3>{title}</h3>
        {description && <p>{description}</p>}
        {children}
      </div>
      {tools && <div className="tools">{tools}</div>}
    </div>
  );
}
export function Empty({ children }: { children: ReactNode }) {
  return <div className="empty">{children}</div>;
}
export function Find({
  value,
  onChange,
  label,
}: {
  value: string;
  onChange: (s: string) => void;
  label: string;
}) {
  return (
    <label className="filter">
      <Search size={16} aria-hidden />
      <Input
        type="search"
        aria-label={label}
        placeholder={label}
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
    </label>
  );
}
export function Confirm({
  title,
  description,
  onConfirm,
  label,
  children,
  danger = false,
}: {
  title: string;
  description: string;
  onConfirm: () => void;
  label: string;
  children: ReactNode;
  danger?: boolean;
}) {
  return (
    <AlertDialog>
      <AlertDialogTrigger asChild>{children}</AlertDialogTrigger>
      <AlertDialogContent className="dialog">
        <AlertDialogHeader>
          <AlertDialogTitle>{title}</AlertDialogTitle>
          <AlertDialogDescription>{description}</AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>Cancel</AlertDialogCancel>
          <AlertDialogAction
            variant={danger ? "destructive" : "default"}
            onClick={onConfirm}
          >
            {label}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
export function Decision({
  entry,
  actions,
}: {
  entry: Entry;
  actions: Actions;
}) {
  const key = "decision:" + entry.id;
  const allow = entry.removed ? "Restore file" : "Let run";
  return (
    <>
      {!entry.removed && (
        <Confirm
          danger
          title={"Remove " + entry.process + "?"}
          label="Close and remove"
          description="This closes the program. Unsaved work will be lost. Carbon moves eligible files to quarantine. Restoring a file later cannot recover unsaved work."
          onConfirm={() =>
            actions.send(
              key,
              { type: "resolve_catch", id: entry.id, action: "remove" },
              "Decision saved",
            )
          }
        >
          <Button
            size="sm"
            disabled={actions.busy(key)}
            variant={entry.waiting ? "destructive" : "outline"}
          >
            Remove
          </Button>
        </Confirm>
      )}
      {(entry.waiting || entry.removed) && (
        <Confirm
          title={allow + ": " + entry.process + "?"}
          label={allow}
          description="Only continue if you recognize this program. This reverses Carbon’s intervention and can affect future decisions for the same file."
          onConfirm={() =>
            actions.send(
              key,
              { type: "resolve_catch", id: entry.id, action: "allow" },
              "Decision saved",
            )
          }
        >
          <Button size="sm" disabled={actions.busy(key)} variant="outline">
            {allow}
          </Button>
        </Confirm>
      )}
    </>
  );
}
export function useFilter() {
  const [query, setQuery] = useState("");
  const matches = (...fields: string[]) =>
    fields.some((s) =>
      s.toLocaleLowerCase().includes(query.trim().toLocaleLowerCase()),
    );
  return { query, setQuery, matches };
}
