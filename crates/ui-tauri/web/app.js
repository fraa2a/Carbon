// The Carbon window. The Rust host sends the whole screen as the `screen`
// event (see src/view.rs for its shape and wording) and takes actions back
// through the `send` command as carbon-proto requests. Nothing here decides
// anything: it draws what it is given.

import { h, render } from './vendor/preact.mjs';
import { useEffect, useRef, useState } from './vendor/hooks.mjs';
import htm from './vendor/htm.mjs';

const html = htm.bind(h);
const tauri = window.__TAURI__;
const appWindow = tauri.window.getCurrentWindow();

const PAGES = [
  { id: 'home', label: 'Home', icon: 'home' },
  { id: 'baits', label: 'Baits', icon: 'baits' },
  { id: 'network', label: 'Network', icon: 'network' },
  { id: 'apps', label: 'Apps', icon: 'apps' },
  { id: 'history', label: 'History', icon: 'history' },
  { id: 'settings', label: 'Settings', icon: 'settings' },
];

// ---------------------------------------------------------------- talking

// Failures from `send`, shown at the bottom of the window until dismissed.
let reportError = () => {};

/** Sends one request to the service. The new state comes back as an event. */
async function send(request) {
  try {
    await tauri.core.invoke('send', { request });
  } catch (error) {
    reportError(`Carbon could not do that: ${error}`);
  }
}

// ---------------------------------------------------------------- pieces

function Icon({ name, size = 20, className = '' }) {
  return html`<span class=${`icon i-${name} s${size} ${className}`} aria-hidden="true"></span>`;
}

function Button({ label, onClick, kind = 'plain', icon, ariaLabel, disabled }) {
  return html`<button class=${`btn ${kind}`} type="button" onClick=${onClick} aria-label=${ariaLabel} disabled=${disabled}>
    ${icon && html`<${Icon} name=${icon} size=${16} />`}<span>${label}</span>
  </button>`;
}

function Toggle({ on, onChange, label }) {
  return html`<button
    class=${`toggle ${on ? 'on' : ''}`}
    type="button"
    role="switch"
    aria-checked=${on}
    aria-label=${label}
    onClick=${() => onChange(!on)}
  ><span class="knob"></span></button>`;
}

/** A small square in the bait's state: filled, hollow, struck or faint. */
function Mark({ mark, tone }) {
  return html`<span class=${`mark ${mark} ${tone ?? ''}`} aria-hidden="true"></span>`;
}

function Panel({ title, note, children, className = '' }) {
  return html`<section class=${`panel ${className}`}>
    ${(title || note) &&
    html`<header class="panel-head">
      ${title && html`<h2>${title}</h2>`}
      ${note && html`<p>${note}</p>`}
    </header>`}
    ${children}
  </section>`;
}

function PageHeader({ icon, title, blurb, children }) {
  return html`<header class="page-head">
    <div class="page-icon"><${Icon} name=${icon} size=${22} /></div>
    <div class="page-text">
      <h1>${title}</h1>
      <p>${blurb}</p>
    </div>
    ${children && html`<div class="page-side">${children}</div>`}
  </header>`;
}

function Waiting() {
  return html`<p class="waiting"><span class="pulse"></span>Waiting for the Carbon service.</p>`;
}

function Empty({ children }) {
  return html`<p class="empty">${children}</p>`;
}

function AlertBand({ title, detail, action, onAction, second, onSecond }) {
  return html`<section class="alert" role="alert">
    <${Icon} name="danger" size=${22} className="bad" />
    <div class="alert-text">
      <h2>${title}</h2>
      <p>${detail}</p>
    </div>
    <div class="alert-actions">
      <${Button} label=${action} kind="danger" onClick=${onAction} />
      ${second && html`<${Button} label=${second} onClick=${onSecond} />`}
    </div>
  </section>`;
}

// ---------------------------------------------------------------- window

function TitleBar({ page }) {
  const [maximized, setMaximized] = useState(false);
  useEffect(() => {
    const check = () => appWindow.isMaximized().then(setMaximized).catch(() => {});
    check();
    const stop = appWindow.onResized(check);
    return () => stop.then((unlisten) => unlisten());
  }, []);

  return html`<header class="titlebar" data-tauri-drag-region>
    <img class="brand-mark" src="carbon.png" alt="" data-tauri-drag-region />
    <span class="brand" data-tauri-drag-region>Carbon</span>
    <span class="crumb" data-tauri-drag-region>/</span>
    <span class="crumb-page" data-tauri-drag-region>${page.label}</span>
    <div class="window-buttons">
      <button class="wb" type="button" aria-label="Minimize" onClick=${() => appWindow.minimize()}>
        <svg viewBox="0 0 10 10" aria-hidden="true"><path d="M0 5h10" /></svg>
      </button>
      <button
        class="wb"
        type="button"
        aria-label=${maximized ? 'Restore' : 'Maximize'}
        onClick=${() => appWindow.toggleMaximize()}
      >
        ${maximized
          ? html`<svg viewBox="0 0 10 10" aria-hidden="true"><path d="M2.5 2.5V.5h7v7h-2M.5 2.5h7v7h-7z" /></svg>`
          : html`<svg viewBox="0 0 10 10" aria-hidden="true"><path d="M.5.5h9v9h-9z" /></svg>`}
      </button>
      <button class="wb close" type="button" aria-label="Close to the tray" onClick=${() => appWindow.close()}>
        <svg viewBox="0 0 10 10" aria-hidden="true"><path d="M0 0l10 10M10 0L0 10" /></svg>
      </button>
    </div>
  </header>`;
}

function Sidebar({ screen, page, setPage }) {
  const apps = screen?.apps ?? [];
  const blocked = apps.filter((a) => a.blocked).length;
  const badges = {
    baits: screen?.armed > 0 ? { text: screen.armed } : null,
    apps: blocked > 0 ? { text: blocked } : null,
    history: screen?.waiting > 0 ? { text: screen.waiting, alert: true } : null,
  };
  return html`<nav class="sidebar" aria-label="Pages">
    <ul>
      ${PAGES.map((p) => {
        const badge = badges[p.id];
        return html`<li key=${p.id}>
          <button
            type="button"
            class=${`nav ${page === p.id ? 'current' : ''}`}
            aria-current=${page === p.id ? 'page' : undefined}
            onClick=${() => setPage(p.id)}
          >
            <${Icon} name=${p.icon} size=${20} />
            <span class="nav-label">${p.label}</span>
            ${badge && html`<span class=${`badge ${badge.alert ? 'alert' : ''}`}>${badge.text}</span>`}
          </button>
        </li>`;
      })}
    </ul>
    <div class="service">
      <span class=${`dot ${screen?.service_tone ?? 'neutral'}`}></span>
      <span>${screen?.service ?? 'Connecting'}</span>
    </div>
  </nav>`;
}

// ---------------------------------------------------------------- home

function Home({ screen }) {
  const shieldIcon = screen.tone === 'good' ? 'shield-check' : 'shield-warning';
  const alert = screen.catch_alert;
  return html`
    ${alert &&
    html`<${AlertBand}
      title=${alert.title}
      detail=${alert.detail}
      action="Remove it"
      onAction=${() => send({ type: 'resolve_catch', id: alert.id, action: 'remove' })}
      second="Let it run"
      onSecond=${() => send({ type: 'resolve_catch', id: alert.id, action: 'allow' })}
    />`}
    ${screen.alert &&
    html`<${AlertBand}
      title=${screen.alert.title}
      detail=${screen.alert.detail}
      action="Replant"
      onAction=${() => send({ type: 'replant_bait', id: screen.alert.bait_id })}
    />`}

    <section class=${`hero ${screen.tone}`}>
      <div class="hero-icon"><${Icon} name=${shieldIcon} size=${40} /></div>
      <div>
        <h1>${screen.headline}</h1>
        <p>${screen.detail}</p>
      </div>
    </section>

    ${screen.round && html`<${BaitCheck} round=${screen.round} watching=${screen.watching} />`}

    ${screen.modules.length > 0 &&
    html`<${Panel} title="What is running">
      <ul class="rows">
        ${screen.modules.map(
          (m) => html`<li class="row module" key=${m.name}>
            <span class=${`dot ${m.tone}`}></span>
            <span class="row-title">${m.name}</span>
            <span class=${`row-state ${m.tone}`}>${m.state}</span>
          </li>`,
        )}
      </ul>
    <//>`}
  `;
}

function BaitCheck({ round, watching }) {
  const minutes = Math.max(1, Math.round((1 - round.elapsed) * 10));
  return html`<${Panel}
    title="Watching all the time"
    note="Windows tells Carbon about every file a program opens, the moment it opens it. A program that opens a bait is frozen and cut off from the internet a split second later."
  >
    <div class=${`live-line ${watching ? 'on' : 'off'}`}>
      <span class="live" aria-hidden="true"></span>
      <span>
        ${watching
          ? 'Watching every bait now'
          : 'Not watching right now: the thief catcher is not running. See What is running below.'}
      </span>
    </div>
    <div class="check-line">
      <${Icon} name="refresh" size=${18} />
      <span class="check-text">
        Extra check that the baits are still whole: ${round.when.toLowerCase()} · next one in ${minutes} min
      </span>
      <${Button} label="Check now" onClick=${() => send({ type: 'check_baits' })} />
    </div>
    ${round.stations.length > 0 &&
    html`<ul class="stations">
      ${round.stations.map(
        (g) => html`<li key=${g.label} class="station">
          <span class="station-label">${g.label}</span>
          <span class="station-count">${g.count}</span>
          <span class="station-marks">${g.marks.map((m, i) => html`<${Mark} key=${i} mark=${m} />`)}</span>
        </li>`,
      )}
    </ul>`}
  <//>`;
}

// ---------------------------------------------------------------- baits

function Baits({ screen }) {
  return html`
    <${PageHeader}
      icon="baits"
      title="Baits"
      blurb="Fake files that look like passwords, wallets and logins. Nothing on your PC uses them, so a program that opens one is up to no good. A bait for an app is only planted when that app is not installed."
    >
      <${Button} label="Check now" icon="refresh" onClick=${() => send({ type: 'check_baits' })} />
    <//>
    ${screen.baits == null
      ? html`<${Waiting} />`
      : groupBySection(screen.baits).map(
          (group) => html`<${Panel} key=${group.title} title=${group.title}>
            <ul class="rows">
              ${group.items.map((bait) => html`<${BaitItem} key=${bait.id} bait=${bait} />`)}
            </ul>
          <//>`,
        )}
  `;
}

/** view.rs names the kind only on the first bait of each kind. */
function groupBySection(baits) {
  const groups = [];
  for (const bait of baits) {
    if (bait.section || groups.length === 0) groups.push({ title: bait.section, items: [] });
    groups[groups.length - 1].items.push(bait);
  }
  return groups;
}

function BaitItem({ bait }) {
  const [confirming, setConfirming] = useState(false);
  const setEnabled = (enabled) => {
    if (enabled && bait.warning && !confirming) {
      setConfirming(true);
      return;
    }
    setConfirming(false);
    send({ type: 'set_bait_enabled', id: bait.id, enabled });
  };
  return html`<li class=${`row bait ${bait.enabled ? '' : 'off'}`}>
    <${Mark} mark=${bait.mark} tone=${bait.tone} />
    <div class="row-body">
      <span class="row-title">${bait.title}</span>
      <span class="row-text">${bait.blurb}</span>
      ${bait.location && html`<span class="row-path">${bait.location}</span>`}
      ${confirming &&
      html`<div class="confirm" role="alertdialog" aria-label=${`Add ${bait.title}?`}>
        <${Icon} name="info" size=${18} className="warn" />
        <p>${bait.warning}</p>
        <div class="confirm-actions">
          <${Button} label="Add anyway" kind="primary" onClick=${() => setEnabled(true)} />
          <${Button} label="Cancel" onClick=${() => setConfirming(false)} />
        </div>
      </div>`}
    </div>
    <div class="row-side">
      <span class=${`row-state ${bait.tone}`}>${bait.state}</span>
      ${bait.changed && html`<${Button} label="Replant" kind="primary" onClick=${() => send({ type: 'replant_bait', id: bait.id })} />`}
      <${Toggle}
        on=${bait.enabled || confirming}
        label=${(bait.enabled ? 'Remove ' : 'Add ') + bait.title}
        onChange=${(on) => (on ? setEnabled(true) : confirming ? setConfirming(false) : setEnabled(false))}
      />
    </div>
  </li>`;
}

// ---------------------------------------------------------------- network

function Network({ screen }) {
  const shield = screen.shield;
  return html`
    <${PageHeader}
      icon="network"
      title="Site blocker"
      blurb="Carbon looks up every site your PC visits. The ones on the lists you turn on never load, in any app. Everything else is looked up the way you choose below."
    >
      ${shield &&
      html`<${Toggle}
        on=${shield.on}
        label="Site blocker"
        onChange=${(enabled) => send({ type: 'set_shield_enabled', enabled })}
      />`}
    <//>
    ${shield == null ? html`<${Waiting} />` : html`<${ShieldPanels} shield=${shield} />`}
  `;
}

function ShieldPanels({ shield }) {
  return html`
    <${Panel} className="sieve">
      <p class=${`sieve-state ${shield.tone}`}><span class=${`dot ${shield.tone}`}></span>${shield.state}</p>
      <div class="sieve-figures">
        <div>
          <strong>${shield.blocked}</strong>
          <span>blocked today</span>
        </div>
        <div>
          <strong>${shield.lookups}</strong>
          <span>sites looked up today</span>
        </div>
      </div>
      <div class="share" role="img" aria-label=${`${Math.round(shield.share * 100)}% of today's lookups were blocked`}>
        <span style=${{ transform: `scaleX(${shield.share})` }}></span>
      </div>
    <//>

    <${Panel} title="Lists" note="Updated every day from HaGeZi's public blocklists.">
      <ul class="rows">
        ${shield.lists.map(
          (list) => html`<li class="row" key=${list.id}>
            <div class="row-body">
              <span class="row-title">${list.title}</span>
              <span class="row-text">${list.blurb}</span>
              ${list.meta && html`<span class="row-meta">${list.meta}</span>`}
            </div>
            <div class="row-side">
              <${Toggle}
                on=${list.enabled}
                label=${(list.enabled ? 'Stop blocking ' : 'Block ') + list.title}
                onChange=${(enabled) => send({ type: 'set_shield_list', id: list.id, enabled })}
              />
            </div>
          </li>`,
        )}
      </ul>
    <//>

    <${Panel} title="Blocked recently" note="If a page you need stopped working, unblock the site it needs.">
      ${shield.recent.length === 0
        ? html`<${Empty}>Nothing blocked yet today.<//>`
        : html`<ul class="rows">
            ${shield.recent.map(
              (site) => html`<${SiteRow}
                key=${site.domain}
                domain=${site.domain}
                detail=${site.detail}
                action="Unblock"
                onAction=${() => send({ type: 'set_site_allowed', domain: site.domain, allowed: true })}
              />`,
            )}
          </ul>`}
    <//>

    ${shield.allowed.length > 0 &&
    html`<${Panel}
      title="Sites you unblocked"
      note="These load even when a list holds them, along with everything under them."
    >
      <ul class="rows">
        ${shield.allowed.map(
          (domain) => html`<${SiteRow}
            key=${domain}
            domain=${domain}
            action="Block again"
            onAction=${() => send({ type: 'set_site_allowed', domain, allowed: false })}
          />`,
        )}
      </ul>
    <//>`}

    <${Panel} title="Looking up the rest" note="Where Carbon asks for the address of every site it lets through.">
      <div class="choices" role="radiogroup" aria-label="Where sites are looked up">
        ${shield.resolvers.map(
          (r) => html`<button
            key=${r.id}
            type="button"
            role="radio"
            aria-checked=${r.chosen}
            class=${`choice ${r.chosen ? 'chosen' : ''}`}
            onClick=${() => !r.chosen && send({ type: 'set_shield_resolver', id: r.id })}
          >
            <span class="radio"></span>
            <span class="choice-text">
              <span class="row-title">${r.title}</span>
              <span class="row-text">${r.blurb}</span>
            </span>
          </button>`,
        )}
      </div>
    <//>
  `;
}

function SiteRow({ domain, detail, action, onAction }) {
  return html`<li class="row site">
    <${Icon} name="blocked" size=${18} />
    <div class="row-body">
      <span class="row-title mono">${domain}</span>
      ${detail && html`<span class="row-meta">${detail}</span>`}
    </div>
    <div class="row-side">
      <${Button} label=${action} ariaLabel=${`${action} ${domain}`} onClick=${onAction} />
    </div>
  </li>`;
}

// ---------------------------------------------------------------- apps

function Apps({ screen }) {
  const [search, setSearch] = useState('');
  const apps = screen.apps;
  const header = html`<${PageHeader}
    icon="apps"
    title="Apps"
    blurb="Programs that used the internet since Carbon started, busiest first. Cut one off and it cannot connect anywhere until you let it back, even after a restart."
  />`;
  if (apps == null) return html`${header}<${Waiting} />`;

  const needle = search.trim().toLowerCase();
  const shown = needle
    ? apps.filter((a) => a.name.toLowerCase().includes(needle) || a.path.toLowerCase().includes(needle))
    : apps;
  const online = apps.filter((a) => a.online).length;
  const blocked = apps.filter((a) => a.blocked).length;

  return html`${header}
    <div class="toolbar">
      <label class="search">
        <${Icon} name="search" size=${18} />
        <input
          type="search"
          placeholder="Find an app"
          aria-label="Find an app"
          value=${search}
          onInput=${(e) => setSearch(e.currentTarget.value)}
        />
      </label>
      <span class="toolbar-note">${online} online now${blocked > 0 ? ` · ${blocked} cut off` : ''}</span>
    </div>
    <${Panel}>
      ${shown.length === 0
        ? html`<${Empty}>
            ${needle
              ? 'No app matches that name.'
              : 'No app has used the internet yet. They show up here as soon as they connect.'}
          <//>`
        : html`<ul class="rows">
            ${shown.map((app) => html`<${AppRow} key=${app.path} app=${app} />`)}
          </ul>`}
    <//>`;
}

function AppRow({ app }) {
  const label = app.blocked ? 'Let back online' : 'Cut off';
  return html`<li class=${`row app ${app.blocked ? 'cut' : ''}`}>
    <span class=${`dot ${app.blocked ? 'bad' : app.online ? 'good' : 'neutral'}`}></span>
    <div class="row-body">
      <span class="row-title">${app.name}</span>
      ${app.detail && html`<span class="row-text">${app.detail}</span>`}
      ${app.hosts && html`<span class="row-meta">Talking to ${app.hosts}</span>`}
      ${app.path && html`<span class="row-path">${app.path}</span>`}
      ${app.note && html`<span class="row-note">${app.note}</span>`}
    </div>
    ${app.can_block &&
    html`<div class="row-side">
      <${Button}
        label=${label}
        kind=${app.blocked ? 'primary' : 'plain'}
        ariaLabel=${`${label} ${app.name}`}
        onClick=${() => send({ type: 'set_app_blocked', path: app.path, blocked: !app.blocked })}
      />
    </div>`}
  </li>`;
}

// ---------------------------------------------------------------- history

function History({ screen }) {
  const history = screen.history;
  return html`
    <${PageHeader}
      icon="history"
      title="History"
      blurb="Every program Carbon caught opening a bait. Removed programs are kept in quarantine, so you can put them back."
    />
    ${history == null
      ? html`<${Waiting} />`
      : history.length === 0
        ? html`<${Panel}><${Empty}>Nothing caught so far. When a program opens a bait, it shows up here.<//><//>`
        : html`<${Panel}>
            <ul class="rows">
              ${history.map((c) => html`<${CatchRow} key=${c.id} item=${c} />`)}
            </ul>
          <//>`}
  `;
}

function CatchRow({ item }) {
  const resolve = (remove) => send({ type: 'resolve_catch', id: item.id, action: remove ? 'remove' : 'allow' });
  const secondLabel = item.removed ? 'Put it back' : item.waiting ? 'Let it run' : 'Remove';
  return html`<li class=${`row catch ${item.waiting ? 'waiting' : ''}`}>
    <${Mark} mark=${item.waiting ? 'changed' : 'off'} tone=${item.tone} />
    <div class="row-body">
      <span class="row-title">${item.process}</span>
      <span class="row-text">${item.what}</span>
      ${item.path && html`<span class="row-path">${item.path}</span>`}
      ${item.note && html`<span class="row-note">${item.note}</span>`}
    </div>
    <div class="row-side">
      <span class=${`row-state ${item.tone}`}>${item.state}</span>
      ${item.waiting && html`<${Button} label="Remove it" kind="danger" onClick=${() => resolve(true)} />`}
      <${Button} label=${secondLabel} onClick=${() => resolve(!item.waiting && !item.removed)} />
    </div>
  </li>`;
}

// ---------------------------------------------------------------- settings

function Settings({ screen }) {
  const [settings, setSettings] = useState(null);
  useEffect(() => {
    tauri.core.invoke('settings').then(setSettings).catch((e) => reportError(`Cannot read the settings: ${e}`));
  }, []);

  const setStart = async (on) => {
    try {
      const now = await tauri.core.invoke('set_start_with_windows', { on });
      setSettings((s) => ({ ...s, start_with_windows: now }));
    } catch (error) {
      reportError(String(error));
    }
  };

  return html`
    <${PageHeader} icon="settings" title="Settings" blurb="How the Carbon window behaves on this PC." />
    <${Panel} title="This window">
      <ul class="rows">
        <li class="row">
          <div class="row-body">
            <span class="row-title">Open in the tray when Windows starts</span>
            <span class="row-text">So a catch shows up on screen the moment it happens.</span>
          </div>
          <div class="row-side">
            ${settings &&
            html`<${Toggle}
              on=${settings.start_with_windows}
              label="Open in the tray when Windows starts"
              onChange=${setStart}
            />`}
          </div>
        </li>
      </ul>
    <//>
    <${Panel} title="About Carbon">
      <ul class="rows">
        <li class="row">
          <div class="row-body">
            <span class="row-title">App ${settings?.version ?? ''} · ${screen?.service ?? 'Connecting'}</span>
            <span class="row-text">
              Free and open source under the GPL 3.0. Icons: Solar by 480 Design, CC BY 4.0. Drawn with Preact and htm, MIT.
            </span>
          </div>
          <div class="row-side">
            <${Button} label="Open the logs" icon="folder" onClick=${() => tauri.core.invoke('open_logs')} />
          </div>
        </li>
      </ul>
    <//>
  `;
}

// ---------------------------------------------------------------- app

const VIEWS = { home: Home, baits: Baits, network: Network, apps: Apps, history: History, settings: Settings };

function App() {
  const [screen, setScreen] = useState(null);
  const [page, setPage] = useState('home');
  const [error, setError] = useState(null);
  const lastCatch = useRef(null);
  const content = useRef(null);

  useEffect(() => {
    reportError = setError;
    tauri.core.invoke('screen').then((s) => s && setScreen(s));
    const stop = tauri.event.listen('screen', (event) => setScreen(event.payload));
    return () => stop.then((unlisten) => unlisten());
  }, []);

  // A new program waiting for a decision takes the window to Home.
  useEffect(() => {
    const id = screen?.catch_alert?.id ?? null;
    if (id !== null && id !== lastCatch.current) setPage('home');
    lastCatch.current = id;
  }, [screen?.catch_alert?.id]);

  // Each page starts at its top.
  useEffect(() => content.current?.scrollTo(0, 0), [page]);

  const current = PAGES.find((p) => p.id === page);
  const View = VIEWS[page];
  return html`
    <${TitleBar} page=${current} />
    <div class="body">
      <${Sidebar} screen=${screen} page=${page} setPage=${setPage} />
      <main class="content" ref=${content}>
        <div class="page" key=${page}>
          ${screen || page === 'settings' ? html`<${View} screen=${screen} />` : html`<${Waiting} />`}
        </div>
      </main>
    </div>
    ${error &&
    html`<div class="toast" role="status">
      <${Icon} name="danger" size=${18} className="bad" />
      <span>${error}</span>
      <button type="button" class="toast-close" aria-label="Dismiss" onClick=${() => setError(null)}>
        <svg viewBox="0 0 10 10" aria-hidden="true"><path d="M0 0l10 10M10 0L0 10" /></svg>
      </button>
    </div>`}
  `;
}

render(html`<${App} />`, document.getElementById('app'));
