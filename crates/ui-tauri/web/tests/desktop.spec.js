import { test, expect } from "@playwright/test";
const base = {
  revision: 1,
  headline: "Protected",
  tone: "good",
  service: "Service 0.1.0",
  service_tone: "good",
  detail: "Live monitoring is on.",
  read_only: false,
  modules: [
    ["link", "App link", "Running"],
    ["baits", "Baits", "14 armed"],
    ["guard", "Guard", "No pending decisions"],
    ["shield", "Site blocker", "127 blocked today"],
    ["apps", "App rules", "3 online"],
  ].map(([id, name, state]) => ({ id, name, state, tone: "good" })),
  round: {
    when: "Checked 2 minutes ago",
    elapsed: 0.2,
    stations: [
      "Files",
      "Browsers",
      "Crypto wallets",
      "Apps",
      "Keys and logins",
    ].map((label, i) => ({
      label,
      marks: Array(i === 0 ? 2 : 3).fill("armed"),
      count: (i === 0 ? 2 : 3) + " in place",
    })),
  },
  alert: null,
  watching: true,
  armed: 14,
  waiting: 0,
  history: [],
  catch_alert: null,
  baits: [
    {
      id: "sample",
      title: "Test file",
      location: "Example folder",
      section: "Files",
      enabled: true,
      state: "In place",
      tone: "good",
      blurb: "A synthetic entry.",
      mark: "armed",
      changed: false,
      warning: "",
    },
  ],
  shield: {
    on: true,
    state: "Filtering system DNS using your selected lists.",
    tone: "good",
    lookups: "2,303",
    blocked: "127",
    share: 0.05,
    lists: [
      {
        id: "test",
        enabled: true,
        title: "Example list",
        blurb: "Sample description",
        meta: "1 site",
      },
    ],
    recent: [{ domain: "sample.test", detail: "1 attempt" }],
    allowed: [],
    resolvers: [
      { id: "test", title: "Network provider", blurb: "Fixture", chosen: true },
    ],
  },
  apps: ["Editor", "Preview", "Notes"].map((name) => ({
    name,
    path: "Example/" + name,
    online: true,
    blocked: false,
    hosts: "test.local",
    detail: "1 connection",
    can_block: true,
    note: "",
  })),
};
async function load(page, initial = base, wait = false) {
  await page.addInitScript(
    ({ initial, wait }) => {
      window.sent = [];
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
              return { version: "0.1.0", start_with_windows: false };
            if (key === "send") {
              window.sent.push(args.request);
              if (window.fail) throw Error("Check unavailable");
              return;
            }
            if (key === "set_start_with_windows") return args.on;
            throw Error("Unexpected request");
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
for (const width of [1280, 960, 720]) {
  test(
    "keyboard navigation, stable layout and bottom-right feedback at " + width,
    async ({ page }, testInfo) => {
      await page.setViewportSize({ width, height: width === 1280 ? 760 : 540 });
      await load(page);
      await expect(
        page.getByRole("heading", { name: "Protected", exact: true }),
      ).toBeVisible();
      await page.evaluate(() => document.fonts.ready);
      await page.screenshot({ path: testInfo.outputPath("overview.png") });
      await expect(page.getByText("No detections recorded")).toBeVisible();
      await expect(page.getByText("Bait coverage")).toHaveCount(0);
      await expect(page.getByText("Service checks")).toHaveCount(0);
      await expect(page.getByText("Baits in place")).toHaveCount(0);
      await expect(page.getByText("Connected", { exact: true })).toHaveCount(0);
      await page.getByRole("button", { name: "Baits", exact: true }).click();
      await page.getByRole("button", { name: "Check now" }).click();
      const toast = page.getByText("Bait check complete");
      await expect(toast).toBeVisible();
      const rect = await toast.boundingBox();
      expect(rect.x).toBeGreaterThan(width / 2);
      expect(rect.y).toBeGreaterThan(350);
      for (const name of [
        "Baits",
        "Network",
        "Apps",
        "History",
        "Settings",
        "Overview",
      ]) {
        await page.getByRole("button", { name, exact: true }).focus();
        await page.keyboard.press("Enter");
        await expect(
          page.getByRole("heading", { name, level: 1 }),
        ).toBeVisible();
        expect(
          await page
            .locator("main")
            .evaluate((el) => el.scrollWidth - el.clientWidth),
        ).toBe(0);
        if (name === "Network")
          await page.screenshot({ path: testInfo.outputPath("network.png") });
      }
    },
  );
}
test("a late startup response and stale tick cannot re-enable healthy state", async ({
  page,
}) => {
  await load(page, base, true);
  await page.waitForFunction(() => window.finish !== undefined);
  await page.evaluate((s) => {
    window.emit({
      ...s,
      revision: 3,
      headline: "Not protected",
      tone: "bad",
      watching: false,
      service_tone: "bad",
    });
    window.finish(s);
    window.emit({ ...s, revision: 2 });
  }, base);
  await expect(
    page.getByRole("heading", { name: "Not protected" }),
  ).toBeVisible();
  await expect(page.getByText("Check now")).toHaveCount(0);
});
test("removal requires confirmation, restores keyboard focus, and issues one command", async ({
  page,
}, testInfo) => {
  const entry = {
    id: 0,
    process: "Fixture",
    waiting: true,
    removed: false,
    path: "Example folder",
    what: "Opened a decoy",
    note: "",
    state: "Waiting",
    tone: "bad",
  };
  await load(page, {
    ...base,
    waiting: 1,
    headline: "Review needed",
    tone: "bad",
    history: [entry],
    catch_alert: {
      id: 0,
      title: "Review Fixture",
      detail: "Inspect this file.",
    },
  });
  await page.getByRole("button", { name: "History", exact: true }).click();
  const trigger = page.getByRole("button", { name: "Remove", exact: true });
  await trigger.click();
  await expect(page.getByRole("button", { name: "Cancel" })).toBeFocused();
  await page.screenshot({ path: testInfo.outputPath("decision.png") });
  await page.keyboard.press("Escape");
  await expect(trigger).toBeFocused();
  expect(await page.evaluate(() => window.sent)).toEqual([]);
  await trigger.click();
  await page.getByRole("button", { name: "Close and remove" }).click();
  expect(await page.evaluate(() => window.sent)).toEqual([
    { type: "resolve_catch", id: 0, action: "remove" },
  ]);
});
test("health only shows no service controls or activity", async ({ page }) => {
  await load(page, {
    ...base,
    read_only: true,
    apps: null,
    shield: null,
    baits: null,
    round: null,
  });
  await expect(page.getByRole("button", { name: "Check now" })).toHaveCount(0);
  await page.getByRole("button", { name: "Network", exact: true }).click();
  await expect(page.getByText("Health-only session")).toBeVisible();
  await expect(page.getByRole("switch")).toHaveCount(0);
});
test("service errors never become success toasts", async ({ page }) => {
  await load(page);
  await page.getByRole("button", { name: "Baits", exact: true }).click();
  await page.evaluate(() => (window.fail = true));
  await page.getByRole("button", { name: "Check now" }).click();
  await expect(page.getByText("Error: Check unavailable")).toBeVisible();
  await expect(page.getByText("Bait check complete")).toHaveCount(0);
});
test("a redacted notice still takes the user to the overview", async ({
  page,
}) => {
  const health = {
    ...base,
    read_only: true,
    review_needed: false,
    apps: null,
    shield: null,
    baits: null,
    round: null,
  };
  await load(page, health);
  await page.getByRole("button", { name: "Settings", exact: true }).click();
  await page.evaluate(
    (s) =>
      window.emit({
        ...s,
        revision: 2,
        review_needed: true,
        headline: "Review needed",
        tone: "bad",
        detail: "A program needs review.",
      }),
    health,
  );
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "Review needed" }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Remove", exact: true }),
  ).toHaveCount(0);
});
test("duplicate clicks cannot enqueue another check while the first is pending", async ({
  page,
}) => {
  await load(page);
  await page.evaluate(() => {
    const invoke = window.__TAURI__.core.invoke;
    window.__TAURI__.core.invoke = async (key, args) => {
      if (key !== "send") return invoke(key, args);
      window.sent.push(args.request);
      await new Promise((resolve) => (window.release = resolve));
    };
  });
  await page.getByRole("button", { name: "Baits", exact: true }).click();
  const check = page.getByRole("button", { name: "Check now" });
  await check.click();
  await expect(page.getByRole("button", { name: "Checking" })).toBeDisabled();
  await page.evaluate(() => window.release());
  await expect(check).toBeEnabled();
  expect(await page.evaluate(() => window.sent)).toEqual([
    { type: "check_baits" },
  ]);
});

const event = {
  id: 8,
  process: "Sample editor.exe",
  waiting: false,
  removed: true,
  path: "Example folder",
  what: "Opened a decoy · 20 minutes ago",
  note: "",
  state: "Removed",
  tone: "neutral",
};
test("the overview prioritizes the current decision and lists recent activity once", async ({
  page,
}, testInfo) => {
  await page.setViewportSize({ width: 1120, height: 690 });
  const candidate = {
    ...event,
    id: 9,
    process: "Example viewer.exe",
    waiting: true,
    removed: false,
    state: "Waiting for you",
    tone: "bad",
  };
  await load(page, {
    ...base,
    waiting: 1,
    review_needed: true,
    headline: "Review needed",
    tone: "bad",
    detail: "Check the flagged program before deciding what to do.",
    history: [candidate, event],
    catch_alert: {
      id: 9,
      title: "Review Example viewer.exe",
      detail:
        "It opened a decoy file. Check the program and its location before deciding.",
    },
  });
  const alert = page.getByRole("alert");
  await expect(alert.getByText("Review Example viewer.exe")).toBeVisible();
  await expect(page.getByText("Sample editor.exe")).toBeVisible();
  await expect(
    page.getByText("Example viewer.exe", { exact: true }),
  ).toHaveCount(0);
  await page.screenshot({ path: testInfo.outputPath("pending.png") });
  const decision = alert.getByRole("button", { name: "Remove", exact: true });
  await decision.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("button", { name: "Cancel" })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(decision).toBeFocused();
  expect(await page.evaluate(() => window.sent)).toEqual([]);
  await page.getByRole("button", { name: /Sample editor/ }).click();
  await expect(
    page.getByRole("heading", { level: 1, name: "History" }),
  ).toBeVisible();
});
test("the home page never claims empty history before it is loaded or discloses stale details", async ({
  page,
}) => {
  await load(page, { ...base, history: null });
  await expect(page.getByText("Loading detection history…")).toBeVisible();
  await expect(page.getByText("No detections recorded")).toHaveCount(0);
  for (const [revision, read_only, service_tone] of [
    [2, true, "good"],
    [3, false, "bad"],
  ]) {
    await page.evaluate((s) => window.emit(s), {
      ...base,
      revision,
      read_only,
      service_tone,
      headline: "Review needed",
      tone: "bad",
      waiting: 1,
      review_needed: true,
      history: [event],
      catch_alert: { id: 8, title: "Do not show this", detail: "Redacted" },
    });
    await expect(
      page.getByRole("heading", { name: "Review needed" }),
    ).toBeVisible();
    await expect(page.getByText("Do not show this")).toHaveCount(0);
    await expect(page.getByText("Sample editor.exe")).toHaveCount(0);
    await expect(page.getByText("View history")).toHaveCount(0);
    await expect(page.getByText("DNS requests blocked today")).toHaveCount(0);
    await expect(
      page.getByRole("button", { name: "Remove", exact: true }),
    ).toHaveCount(0);
  }
});
test("recent detections are bounded and readable in the minimum window", async ({
  page,
}, testInfo) => {
  await page.setViewportSize({ width: 720, height: 540 });
  await load(page, {
    ...base,
    history: Array.from({ length: 7 }, (_, i) => ({
      ...event,
      id: i,
      process: i === 0 ? "Sample ".repeat(20) : "Example " + i,
    })),
  });
  await expect(page.locator(".incident")).toHaveCount(5);
  expect(
    await page
      .locator("main")
      .evaluate((el) => el.scrollWidth - el.clientWidth),
  ).toBe(0);
  await page.screenshot({ path: testInfo.outputPath("recent.png") });
});
