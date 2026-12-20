import { Button } from "../components/ui/button";
import { Icon } from "../icons";
import { desktop, type Actions, type Snapshot } from "../bridge";

/** The service stopped while the window was open: nothing else works. */
export function Offline({ s, actions }: { s: Snapshot; actions: Actions }) {
  const starting = actions.busy("service");
  return (
    <div className={"offline hero " + s.tone}>
      <img src="./carbon.png" alt="" />
      <h1>{s.headline}</h1>
      <p>{s.detail}</p>
      <div className="tools">
        <Button
          variant="outline"
          onClick={() =>
            void actions.run("logs", () => desktop!.core.invoke("open_logs"))
          }
        >
          <Icon name="folder" />
          Open logs
        </Button>
        <Button
          disabled={starting}
          onClick={() =>
            void actions.run("service", () =>
              desktop!.core.invoke("start_service"),
            )
          }
        >
          <Icon
            name={starting ? "refresh" : "power"}
            className={starting ? "spin" : ""}
          />
          {starting ? "Starting" : "Start the service"}
        </Button>
      </div>
    </div>
  );
}
