const bait = (id, kind, title, blurb, more = {}) => ({
  id,
  kind,
  title,
  blurb,
  location: "C:\\Users\\sample\\" + id,
  enabled: true,
  changed: false,
  planted: true,
  reason: "",
  warning: "",
  ...more,
});
const profile =
  "An extra profile with fake saved logins. Thieves copy every profile, the browser never opens this one.";
const app = (name, hosts, more = {}) => ({
  path: "C:\\Program Files\\Sample\\" + name,
  name,
  status: "Online now",
  connections: 2,
  hosts,
  online: true,
  listening: false,
  windows: false,
  blocked: false,
  can_block: true,
  note: "",
  ...more,
});

export const entry = (id, more = {}) => ({
  id,
  at: Math.floor(Date.now() / 1000) - id * 5000,
  process: "invoice_viewer.exe",
  what: "Opened the Chrome profile bait",
  ago: "2 minutes ago",
  path: "C:\\Users\\sample\\Downloads\\invoice_viewer.exe",
  fate: "closed",
  held: false,
  done: "Frozen and cut off the internet",
  note: "",
  parent: "explorer.exe",
  cmdline: "",
  hash: "01234567…89abcdef",
  signed: false,
  downloaded: true,
  shared: false,
  ...more,
});

export const base = {
  revision: 1,
  read_only: false,
  review_needed: false,
  headline: "Protected",
  detail: "Baits are in place and harmful sites are blocked.",
  tone: "good",
  service: "Service 0.1.1",
  service_tone: "good",
  modules: [
    ["baits", "Baits", "16 in place"],
    ["guard", "Thief catcher", "Watching 16 baits"],
    ["shield", "Site blocker", "127 blocked today"],
    ["apps", "Apps", "9 online"],
  ].map(([id, name, state]) => ({ id, name, state, tone: "good" })),
  problems: [],
  av_line: "Microsoft Defender is on.",
  av_on: true,
  agents: {
    on: true,
    strict: true,
    agents: [
      ["claude", "Claude Code", "Found, signed", true],
      ["codex", "Codex", "Not found on this PC", false],
    ].map(([id, name, status, enabled]) => ({
      id,
      name,
      status,
      enabled,
      path: "",
      tone: "neutral",
    })),
    bypasses: [],
  },
  trusted: [
    {
      path: "C:\\Tools\\backup\\backup.exe",
      sha256: "a".repeat(64),
      detail: "SHA-256 aaaaaaaa…aaaaaaaa",
    },
  ],
  watching: true,
  baits_checked: "Checked 2 minutes ago",
  baits: [
    bait("chrome-profile", "browsers", "Chrome profile", profile),
    bait("edge-profile", "browsers", "Edge profile", profile),
    bait("brave-profile", "browsers", "Brave profile", profile),
    bait("vivaldi-profile", "browsers", "Vivaldi profile", profile),
    bait("yandex-profile", "browsers", "Yandex profile", profile),
    bait("opera-profile", "browsers", "Opera profile", profile),
    bait("firefox-profile", "browsers", "Firefox profile", profile),
    bait(
      "metamask",
      "wallets",
      "MetaMask wallet",
      "The wallet thieves want most, in a fake browser profile of its own.",
    ),
    bait(
      "exodus",
      "wallets",
      "Exodus wallet",
      "Fake wallet files where Exodus keeps its own.",
    ),
    bait(
      "electrum",
      "wallets",
      "Electrum wallet",
      "A fake wallet file where Electrum keeps its own.",
    ),
    bait(
      "atomic",
      "wallets",
      "Atomic wallet",
      "Fake wallet files where Atomic Wallet keeps its own.",
    ),
    bait(
      "password-list",
      "files",
      "Password list",
      "A password list on the Desktop, the first place thieves look.",
    ),
    bait(
      "keepass",
      "files",
      "KeePass database",
      "Thieves copy password databases and try to crack them later.",
    ),
    bait(
      "discord",
      "apps",
      "Discord login",
      "Token grabbers steal Discord logins from this folder.",
      {
        enabled: false,
        planted: false,
        location: "",
        reason: "Discord is installed, so its real folder is left alone",
      },
    ),
    bait(
      "telegram",
      "apps",
      "Telegram session",
      "A copied Telegram folder lets a thief into your account.",
    ),
    bait(
      "aws-keys",
      "credentials",
      "AWS keys",
      "Cloud keys are worth money, so stealers copy them first.",
    ),
    bait(
      "ssh-key",
      "credentials",
      "SSH key backup",
      "Stealers copy the keys that log in to servers.",
      {
        enabled: false,
        planted: false,
        location: "",
        warning: "This goes in your real .ssh folder, next to your real keys.",
      },
    ),
  ],
  catch_alert: null,
  waiting: 0,
  history: [],
  shield: {
    on: true,
    state: "Every app on this PC is filtered with the lists you turned on.",
    tone: "good",
    blocked_today: "127",
    lookups_today: "2,303",
    lists: [
      ["tif", "Threats", "Malware, phishing and scam sites.", true],
      ["ads", "Ads and trackers", "Ads, tracking and telemetry.", false],
    ].map(([id, title, blurb, enabled]) => ({
      id,
      title,
      blurb,
      enabled,
      meta: "230,861 sites · updated 3 hours ago",
    })),
    blocked: ["casino.example"],
    allowed: ["shop.example"],
    resolvers: [
      ["system", "Your network", "The provider you already use.", true],
      ["quad9", "Quad9", "Blocks known threats too, encrypted.", false],
      ["cloudflare", "Cloudflare", "Fast and encrypted.", false],
    ].map(([id, title, blurb, chosen]) => ({ id, title, blurb, chosen })),
  },
  apps: [
    app("browser.exe", ["news.example", "video.example", "mail.example"]),
    app("chat.exe", ["chat.example"]),
    app("editor.exe", ["updates.example"]),
    app("game.exe", ["play.example"]),
    app("mail.exe", ["mail.example"]),
    app("music.exe", ["stream.example", "covers.example"]),
    app("notes.exe", ["sync.example"]),
    app("photos.exe", []),
    app("sync.exe", ["files.example"], { listening: true }),
    app("video.exe", ["video.example"]),
    app("svchost.exe", ["windows.example"], {
      windows: true,
      can_block: false,
      note: "Windows needs it",
    }),
    app("old.exe", [], {
      online: false,
      connections: 0,
      status: "Online 3 hours ago",
    }),
    app("snoop.exe", ["ads.example"], {
      online: false,
      blocked: true,
      connections: 0,
      status: "Blocked",
    }),
  ],
};

export const off = {
  ...base,
  headline: "Not protected",
  detail: "Baits and the site blocker are both off.",
  tone: "bad",
  problems: [
    {
      title: "No baits are in place",
      detail: "A thief would go unnoticed.",
      tone: "warn",
      page: "Baits",
    },
    {
      title: "The site blocker is off",
      detail: "Harmful sites can open in every app.",
      tone: "warn",
      page: "Sites",
    },
  ],
  baits: base.baits.map((b) => ({ ...b, enabled: false, planted: false })),
  shield: {
    ...base.shield,
    on: false,
    tone: "neutral",
    state: "Off. No site is blocked.",
  },
};

export const health = {
  ...base,
  read_only: true,
  baits: null,
  shield: null,
  apps: null,
  history: null,
  trusted: null,
  agents: null,
};

export const offline = {
  ...health,
  read_only: false,
  headline: "Not protected",
  detail: "The Carbon service is not running.",
  tone: "bad",
  service: "Service offline",
  service_tone: "bad",
  modules: [],
};

/** Opens the page with a fake desktop. `wait` holds the first answer back. */
export async function load(page, initial = base, wait = false) {
  await page.addInitScript(
    ({ initial, wait }) => {
      window.sent = [];
      window.report = {
        bait: "Password list",
        caught_in_ms: 38,
        frozen: true,
        offline: true,
        site_blocked: true,
        problem: null,
      };
      window.__TAURI__ = {
        window: {
          getCurrentWindow: () => ({
            onResized: async () => () => {},
            isMaximized: async () => false,
          }),
        },
        core: {
          invoke: async (key, args) => {
            if (key === "screen")
              return wait ? new Promise((r) => (window.finish = r)) : initial;
            if (key === "settings")
              return { version: "0.1.1", start_with_windows: false };
            if (key === "program_details") {
              const name = args.path.split("\\").pop().replace(".exe", "");
              return {
                title: name[0].toUpperCase() + name.slice(1),
                icon: [],
              };
            }
            if (key === "send") {
              window.sent.push(args.request);
              if (window.hold)
                await new Promise((resolve) => (window.release = resolve));
              if (window.fail) throw Error("Check unavailable");
              return;
            }
            if (key === "run_test") return window.report;
            if (key === "check_update") return window.newer ?? null;
            if (key === "start_service" || key === "install_update") {
              window.sent.push(key);
              if (window.fail) throw "Windows needs your permission";
              return;
            }
            if (key === "set_start_with_windows") return args.on;
            throw Error("Unexpected request " + key);
          },
        },
        event: {
          listen: async (_, cb) => {
            window.emit = (s) => cb({ payload: s });
            return () => {};
          },
        },
      };
    },
    { initial, wait },
  );
  await page.goto("/");
  await page.waitForFunction(() => window.emit !== undefined);
}
