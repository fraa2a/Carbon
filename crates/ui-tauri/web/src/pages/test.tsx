import { useEffect, useState } from "react";
import { Button } from "../components/ui/button";
import { Dialog } from "../components/ui/dialog";
import { Icon, type IconName } from "../icons";
import { desktop, type TestReport } from "../bridge";

type Result = "pass" | "fail" | "skip" | "run" | "idle";
type Step = { icon: IconName; title: string; result: Result; note?: string };

const check = (value: boolean | null): Result =>
  value === null ? "skip" : value ? "pass" : "fail";

function stepsOf(report: TestReport | null, idle: Result): Step[] {
  const step = (icon: IconName, title: string, seen?: [Result, string?]) => ({
    icon,
    title,
    result: seen?.[0] ?? idle,
    note: seen?.[1],
  });
  const r = report;
  return [
    step(
      "bug",
      "Fake thief opens a bait",
      r ? [r.bait ? "pass" : "skip", r.bait ?? "Not started"] : undefined,
    ),
    step(
      "search",
      "Carbon notices it",
      r
        ? r.caught_in_ms === null
          ? [r.bait ? "fail" : "skip", r.bait ? "Not caught" : undefined]
          : ["pass", `In ${r.caught_in_ms} ms`]
        : undefined,
    ),
    step("freeze", "The program is frozen", r ? [check(r.frozen)] : undefined),
    step("router", "Its internet is cut", r ? [check(r.offline)] : undefined),
    step(
      "sites",
      "The site blocker refuses a harmful site",
      r ? [check(r.site_blocked)] : undefined,
    ),
    ...(r && r.quarantine_verified !== undefined
      ? [
          step("antivirus", "Quarantine and restore integrity", [
            check(
              r.quarantine_verified === null || r.restore_verified === null
                ? null
                : Boolean(r.quarantine_verified && r.restore_verified),
            ),
          ]),
        ]
      : []),
  ];
}

const words: Record<Result, string> = {
  pass: "Yes",
  fail: "No",
  skip: "Not checked",
  run: "Testing",
  idle: "",
};

function verdict(report: TestReport) {
  const seen = [
    report.frozen,
    report.offline,
    report.site_blocked,
    ...(report.offline_ipv6 !== undefined ? [report.offline_ipv6] : []),
    ...(report.offline_udp !== undefined ? [report.offline_udp] : []),
    ...(report.quarantine_verified !== undefined ? [report.quarantine_verified] : []),
    ...(report.restore_verified !== undefined ? [report.restore_verified] : []),
  ];
  if (!report.bait) return "The test could not start";
  if (report.caught_in_ms === null) return "The fake thief got away";
  if (seen.includes(false)) return "Caught, but not everything worked";
  return seen.includes(null)
    ? "Caught. Some checks could not run"
    : "Your protection works";
}

export function TestDialog({
  open,
  onClose,
}: {
  open: boolean;
  onClose: () => void;
}) {
  const [running, setRunning] = useState(false);
  const [report, setReport] = useState<TestReport | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    if (!open || running) return;
    setReport(null);
    setError("");
  }, [open]);

  async function start() {
    setRunning(true);
    setReport(null);
    setError("");
    try {
      setReport(await desktop!.core.invoke<TestReport>("run_test"));
    } catch (e) {
      setError(String(e));
    } finally {
      setRunning(false);
    }
  }
  const title = report
    ? verdict(report)
    : error
      ? "The test could not run"
      : running
        ? "Testing your protection"
        : "Test your protection";
  return (
    <Dialog
      open={open}
      onClose={onClose}
      title={title}
      footer={
        <>
          <Button variant="outline" onClick={onClose}>
            Close
          </Button>
          <Button disabled={running} onClick={() => void start()}>
            <Icon
              name={running ? "refresh" : "play"}
              className={running ? "spin" : ""}
            />
            {running
              ? "Testing"
              : report || error
                ? "Test again"
                : "Start test"}
          </Button>
        </>
      }
    >
      <ol className="steps" aria-live="polite">
        {stepsOf(report, running ? "run" : "idle").map((step) => (
          <li key={step.title} className={step.result}>
            <span className="tile">
              <Icon name={step.icon} />
            </span>
            <span className="wording">{step.title}</span>
            <span className="result">
              {step.note ?? words[step.result]}
              {step.result === "pass" && <Icon name="ok-bold" />}
              {step.result === "fail" && <Icon name="no-bold" />}
            </span>
          </li>
        ))}
      </ol>
      <p className="note">
        {error ||
          report?.problem ||
          (report
            ? "The fake thief was closed and deleted."
            : "Carbon starts its own harmless program that behaves like a password stealer. Nothing of yours is read or sent, and it is deleted afterwards.")}
      </p>
    </Dialog>
  );
}
