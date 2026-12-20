import { useState } from "react";
import {
  Card,
  Empty,
  Loading,
  PageHead,
  Pill,
  Segments,
} from "../components/common";
import { Button } from "../components/ui/button";
import { Input } from "../components/ui/input";
import { Switch } from "../components/ui/switch";
import { Icon } from "../icons";
import type { Actions, Shield } from "../bridge";
import type { ViewProps } from "./index";

export function Sites({ s, actions }: ViewProps) {
  const shield = s.shield;
  if (!shield) return <Loading>Getting the site blocker ready</Loading>;
  return (
    <>
      <PageHead title="Site blocker">{shield.state}</PageHead>
      <div className={"card master " + shield.tone}>
        <Icon name={shield.on ? "sites-bold" : "sites"} className="signal" />
        <div className="wording">
          <strong>{shield.on ? "On" : "Off"}</strong>
          <p>
            {shield.on
              ? `${shield.blocked_today} of ${shield.lookups_today} requests blocked today`
              : "Turn it on to block harmful sites in every app"}
          </p>
        </div>
        <Switch
          aria-label="Site blocker"
          checked={shield.on}
          onCheckedChange={(enabled) =>
            void actions.send("shield", { type: "set_shield_enabled", enabled })
          }
        />
      </div>
      <div className="columns">
        <OwnSites shield={shield} actions={actions} />
        <Card title="Filter lists">
          <ul className="rows">
            {shield.lists.map((list) => (
              <li key={list.id}>
                <div className="wording">
                  <strong>{list.title}</strong>
                  <p>{list.blurb}</p>
                  <small>{list.meta}</small>
                </div>
                <Switch
                  aria-label={list.title}
                  checked={list.enabled}
                  onCheckedChange={(enabled) =>
                    void actions.send(
                      "list:" + list.id,
                      { type: "set_shield_list", id: list.id, enabled },
                      `${list.title} is ${enabled ? "on" : "off"}`,
                    )
                  }
                />
              </li>
            ))}
          </ul>
        </Card>
      </div>
      <Card title="Who answers for allowed sites">
        <div className="choices" role="radiogroup" aria-label="DNS provider">
          {shield.resolvers.map((resolver) => (
            <label key={resolver.id}>
              <input
                type="radio"
                name="resolver"
                checked={resolver.chosen}
                onChange={() =>
                  void actions.send(
                    "resolver",
                    { type: "set_shield_resolver", id: resolver.id },
                    `${resolver.title} is in use`,
                  )
                }
              />
              <strong>{resolver.title}</strong>
              <p>{resolver.blurb}</p>
            </label>
          ))}
        </div>
      </Card>
      <Card title="Encrypted DNS fallback policy">
        <div className="choices" role="radiogroup" aria-label="DNS fallback mode">
          {(
            [
              {
                id: "compatible",
                title: "Compatible",
                blurb: "Prioritizes connectivity and falls back to network DNS quietly when encrypted DNS is blocked.",
              },
              {
                id: "balanced",
                title: "Balanced",
                blurb: "Falls back to network DNS when encrypted DNS is unreachable and shows a visible warning.",
              },
              {
                id: "strict",
                title: "Strict",
                blurb: "Requires encrypted DNS for all public lookups. Blocks fallback to unencrypted network DNS.",
              },
            ] as const
          ).map((mode) => (
            <label key={mode.id}>
              <input
                type="radio"
                name="dns-mode"
                checked={(shield.dns_mode ?? "balanced") === mode.id}
                onChange={() =>
                  void actions.send(
                    "dns-mode",
                    { type: "set_shield_dns_mode", mode: mode.id },
                    `DNS mode set to ${mode.title}`,
                  )
                }
              />
              <strong>{mode.title}</strong>
              <p>{mode.blurb}</p>
            </label>
          ))}
        </div>
      </Card>
    </>
  );
}

/** A pasted address becomes its bare site: the service checks the rest. */
const siteOf = (text: string) =>
  text
    .trim()
    .toLowerCase()
    .replace(/^[a-z][a-z0-9+.-]*:\/\//, "")
    .replace(/^[^/?#]*@/, "")
    .replace(/[/?#].*$/, "")
    .replace(/:\d+$/, "")
    .replace(/^(\*\.|www\.)/, "")
    .replace(/\.$/, "");

function OwnSites({ shield, actions }: { shield: Shield; actions: Actions }) {
  const [text, setText] = useState("");
  const [rule, setRule] = useState<"block" | "allow">("block");
  const rules = [
    ...shield.blocked.map((domain) => ({ domain, blocked: true })),
    ...shield.allowed.map((domain) => ({ domain, blocked: false })),
  ].sort((a, b) => a.domain.localeCompare(b.domain));

  async function add() {
    const domain = siteOf(text);
    if (!domain) return;
    const done = `${domain} is ${rule === "block" ? "blocked" : "allowed"}`;
    const saved = await actions.send(
      "add-site",
      rule === "block"
        ? { type: "set_site_blocked", domain, blocked: true }
        : { type: "set_site_allowed", domain, allowed: true },
      done,
    );
    if (saved) setText("");
  }
  return (
    <Card title="Your sites">
      <form
        className="add-site"
        onSubmit={(e) => {
          e.preventDefault();
          void add();
        }}
      >
        <Input
          aria-label="Site"
          placeholder="example.com"
          autoComplete="off"
          spellCheck={false}
          value={text}
          onChange={(e) => setText(e.target.value)}
        />
        <Segments
          label="What to do with the site"
          value={rule}
          onChange={setRule}
          options={[
            { id: "block", title: "Block" },
            { id: "allow", title: "Allow" },
          ]}
        />
        <Button
          type="submit"
          disabled={!siteOf(text) || actions.busy("add-site")}
        >
          Add
        </Button>
      </form>
      {rules.length ? (
        <ul className="rows bounded">
          {rules.map(({ domain, blocked }) => (
            <li key={domain}>
              <div className="wording">
                <strong>{domain}</strong>
              </div>
              <Pill tone={blocked ? "bad" : "good"}>
                {blocked ? "Blocked" : "Allowed"}
              </Pill>
              <button
                className="icon-button trash"
                aria-label={`Remove ${domain}`}
                title="Remove"
                disabled={actions.busy("site:" + domain)}
                onClick={() =>
                  void actions.send(
                    "site:" + domain,
                    blocked
                      ? { type: "set_site_blocked", domain, blocked: false }
                      : { type: "set_site_allowed", domain, allowed: false },
                    `${domain} removed`,
                  )
                }
              >
                <Icon name="trash" />
              </button>
            </li>
          ))}
        </ul>
      ) : (
        <Empty icon="global" title="No sites added">
          Your own choices win over the filter lists, subdomains included.
        </Empty>
      )}
    </Card>
  );
}
