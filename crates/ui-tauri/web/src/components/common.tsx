import { useEffect, useState, type ReactNode } from "react";
import { Tooltip } from "radix-ui";
import { Icon, type IconName } from "../icons";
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
import type { Tone } from "../bridge";

export function Card({
  title,
  aside,
  children,
  className = "",
}: {
  title?: string;
  aside?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={"card " + className}>
      {title && (
        <header>
          <h2>{title}</h2>
          {aside}
        </header>
      )}
      {children}
    </section>
  );
}

/** The page title, one line about it, and its actions. */
export function PageHead({
  title,
  children,
  tools,
}: {
  title: string;
  children?: ReactNode;
  tools?: ReactNode;
}) {
  return (
    <div className="page-head">
      <div>
        <h1>{title}</h1>
        {children && <p>{children}</p>}
      </div>
      {tools && <div className="tools">{tools}</div>}
    </div>
  );
}

export function Pill({ tone, children }: { tone: Tone; children: ReactNode }) {
  return <span className={"pill " + tone}>{children}</span>;
}

export function Tip({
  label,
  side = "top",
  children,
}: {
  label: string;
  side?: "top" | "right";
  children: ReactNode;
}) {
  return (
    <Tooltip.Root>
      <Tooltip.Trigger asChild>{children}</Tooltip.Trigger>
      <Tooltip.Portal>
        <Tooltip.Content
          className="tooltip"
          side={side}
          sideOffset={8}
          collisionPadding={8}
        >
          {label}
        </Tooltip.Content>
      </Tooltip.Portal>
    </Tooltip.Root>
  );
}

export function Empty({
  icon,
  title,
  children,
  action,
}: {
  icon: IconName;
  title: string;
  children?: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="empty">
      <Icon name={icon} />
      <strong>{title}</strong>
      {children && <p>{children}</p>}
      {action}
    </div>
  );
}

export function Loading({ children }: { children: ReactNode }) {
  return (
    <div className="empty" role="status">
      <Icon name="refresh" className="spin" />
      <strong>{children}</strong>
    </div>
  );
}

export function Find({
  value,
  onChange,
  label,
}: {
  value: string;
  onChange: (value: string) => void;
  label: string;
}) {
  return (
    <label className="find">
      <Icon name="search" />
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

/** One choice out of a few, drawn as a rounded strip. */
export function Segments<T extends string>({
  label,
  value,
  onChange,
  options,
}: {
  label: string;
  value: T;
  onChange: (value: T) => void;
  options: Array<{ id: T; title: string; count?: number }>;
}) {
  return (
    <div className="segments" role="group" aria-label={label}>
      {options.map(({ id, title, count }) => (
        <button
          key={id}
          type="button"
          aria-pressed={value === id}
          onClick={() => onChange(id)}
        >
          {title}
          {count !== undefined && <span>{count}</span>}
        </button>
      ))}
    </div>
  );
}

/** Cuts a list into pages. Shows the last page when the list shrinks. */
export function usePages<T>(items: T[], size: number, resetOn: string) {
  const [page, setPage] = useState(0);
  useEffect(() => setPage(0), [resetOn]);
  const last = Math.max(0, Math.ceil(items.length / size) - 1);
  const at = Math.min(page, last);
  const from = at * size;
  const pager = last > 0 && (
    <div className="pager">
      <span>
        {from + 1} to {Math.min(from + size, items.length)} of {items.length}
      </span>
      <button
        className="icon-button"
        aria-label="Previous page"
        disabled={at === 0}
        onClick={() => setPage(at - 1)}
      >
        <Icon name="back" />
      </button>
      <button
        className="icon-button"
        aria-label="Next page"
        disabled={at === last}
        onClick={() => setPage(at + 1)}
      >
        <Icon name="next" />
      </button>
    </div>
  );
  return { shown: items.slice(from, from + size), pager };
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
      <AlertDialogContent className="confirm">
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

/** A program's own icon, or a plain box while there is none. */
export function ProgramIcon({ src }: { src: string }) {
  return (
    <span className="tile">
      {src ? <img src={src} alt="" /> : <Icon name="program" />}
    </span>
  );
}

/** Label and value lines. Lines without a value are left out. */
export function Facts({ items }: { items: Array<[string, ReactNode]> }) {
  return (
    <dl className="facts">
      {items
        .filter(([, value]) => value)
        .map(([label, value]) => (
          <div key={label}>
            <dt>{label}</dt>
            <dd>{value}</dd>
          </div>
        ))}
    </dl>
  );
}

export const fileName = (path: string) => path.split(/[\\/]/).pop() || path;

export function matches(query: string, ...fields: string[]) {
  const wanted = query.trim().toLocaleLowerCase();
  return fields.some((field) => field.toLocaleLowerCase().includes(wanted));
}
