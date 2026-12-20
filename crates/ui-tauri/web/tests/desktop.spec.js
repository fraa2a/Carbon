import { test, expect } from "@playwright/test";
import { base, entry, health, load, off, offline } from "./fixture.js";

const labels = [
  "Baits",
  "Site blocker",
  "Apps",
  "History",
  "Settings",
  "Overview",
];
const open = (page, name) =>
  page
    .getByRole("navigation")
    .getByRole("button", { name: new RegExp("^" + name) })
    .click();
const sent = (page) => page.evaluate(() => window.sent);

for (const [width, height] of [
  [1120, 760],
  [960, 700],
  [720, 540],
]) {
  test(`every page fits at ${width}`, async ({ page }, info) => {
    await page.setViewportSize({ width, height });
    await load(page, {
      ...base,
      history: [
        entry(1, { fate: "quarantined", held: true }),
        entry(2, { process: "Long name ".repeat(20) + ".exe" }),
      ],
    });
    for (const name of labels) {
      await page
        .getByRole("navigation")
        .getByRole("button", { name, exact: true })
        .focus();
      await page.keyboard.press("Enter");
      await expect(
        page.getByRole("heading", {
          level: 1,
          name: name === "Overview" ? "Protected" : name,
        }),
      ).toBeVisible();
      const overflow = await page
        .locator("main")
        .evaluate(
          (el) =>
            Math.max(
              ...[...el.querySelectorAll("*")].map(
                (child) => child.getBoundingClientRect().right,
              ),
            ) - el.getBoundingClientRect().right,
        );
      expect(overflow).toBeLessThanOrEqual(0);
      await page.screenshot({ path: info.outputPath(name + ".png") });
    }
  });
}

test("a late answer and a stale tick cannot bring back a healthy state", async ({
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
      service_tone: "bad",
    });
    window.finish(s);
    window.emit({ ...s, revision: 2 });
  }, base);
  await expect(
    page.getByRole("heading", { name: "Not protected" }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Test protection" }),
  ).toHaveCount(0);
  await expect(page.getByRole("switch")).toHaveCount(0);
});

test("a caught program takes the overview and quarantine asks first", async ({
  page,
}) => {
  const caught = entry(0, { fate: "waiting" });
  await load(page, {
    ...base,
    waiting: 1,
    review_needed: true,
    headline: "Review needed",
    tone: "bad",
    history: [caught],
    catch_alert: caught,
  });
  const trigger = page
    .getByRole("alert")
    .getByRole("button", { name: "Quarantine", exact: true });
  await trigger.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("button", { name: "Cancel" })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(trigger).toBeFocused();
  expect(await sent(page)).toEqual([]);
  await trigger.click();
  await page.getByRole("button", { name: "Close and quarantine" }).click();
  expect(await sent(page)).toEqual([
    { type: "resolve_catch", id: 0, action: "remove" },
  ]);
});

test("a copy that is not installed shows nothing private", async ({ page }) => {
  await load(page, {
    ...health,
    // Never sent by the service here, and never shown if it were.
    history: [entry(1)],
    catch_alert: entry(1, { fate: "waiting" }),
    waiting: 1,
  });
  await expect(page.getByRole("switch")).toHaveCount(0);
  await expect(page.getByText("invoice_viewer.exe")).toHaveCount(0);
  for (const name of ["Baits", "Site blocker", "Apps", "History"]) {
    await open(page, name);
    await expect(page.getByText("Open the installed Carbon")).toBeVisible();
  }
});

test("a redacted notice still brings up the overview", async ({ page }) => {
  await load(page, health);
  await open(page, "Settings");
  await page.evaluate(
    (s) =>
      window.emit({
        ...s,
        revision: 2,
        review_needed: true,
        headline: "Review needed",
        tone: "bad",
      }),
    health,
  );
  await expect(
    page.getByRole("heading", { name: "Review needed" }),
  ).toBeVisible();
});

test("a refused request never looks like a success", async ({ page }) => {
  await load(page);
  await open(page, "Baits");
  await page.evaluate(() => (window.fail = true));
  await page.getByRole("button", { name: "Check now" }).click();
  await expect(page.getByText("Error: Check unavailable")).toBeVisible();
  await expect(page.getByText("Bait check complete")).toHaveCount(0);
});

test("a second click waits for the first", async ({ page }) => {
  await load(page);
  await open(page, "Baits");
  await page.evaluate(() => (window.hold = true));
  await page.getByRole("button", { name: "Check now" }).click();
  await expect(page.getByRole("button", { name: "Checking" })).toBeDisabled();
  await page.evaluate(() => window.release());
  await expect(page.getByRole("button", { name: "Check now" })).toBeEnabled();
  expect(await sent(page)).toEqual([{ type: "check_baits" }]);
});

test("turn on protection starts baits and the site blocker", async ({
  page,
}) => {
  await load(page, off);
  await page.getByRole("button", { name: "Turn on protection" }).click();
  await expect
    .poll(() => sent(page))
    .toEqual([
      { type: "set_all_baits_enabled", enabled: true },
      { type: "set_shield_enabled", enabled: true },
    ]);
});

test("the test never calls a failed check a success", async ({ page }) => {
  await load(page);
  await page.getByRole("button", { name: "Test protection" }).click();
  await page.getByRole("button", { name: "Start test" }).click();
  await expect(
    page.getByRole("heading", { name: "Your protection works" }),
  ).toBeVisible();
  await page.evaluate(() => (window.report.offline = null));
  await page.getByRole("button", { name: "Test again" }).click();
  await expect(
    page.getByRole("heading", { name: "Some checks could not run" }),
  ).toBeVisible();
  await page.evaluate(() => (window.report.offline = false));
  await page.getByRole("button", { name: "Test again" }).click();
  await expect(
    page.getByRole("heading", { name: "not everything worked" }),
  ).toBeVisible();
});

test("a pasted address becomes a site, and stays when refused", async ({
  page,
}) => {
  await load(page);
  await open(page, "Site blocker");
  const field = page.getByRole("textbox", { name: "Site", exact: true });
  await field.fill("https://user@www.Sample.test:8080/path?q=1");
  await page.evaluate(() => (window.fail = true));
  await page.keyboard.press("Enter");
  await expect(page.getByText("Error: Check unavailable")).toBeVisible();
  await expect(field).not.toHaveValue("");
  await page.evaluate(() => (window.fail = false));
  await page.keyboard.press("Enter");
  await expect(field).toHaveValue("");
  expect((await sent(page)).at(-1)).toEqual({
    type: "set_site_blocked",
    domain: "sample.test",
    blocked: true,
  });
});

test("a bait with a warning turns on only after the question", async ({
  page,
}) => {
  await load(page);
  await open(page, "Baits");
  const toggle = page.getByRole("switch", { name: "SSH key backup" });
  await toggle.click();
  expect(await sent(page)).toEqual([]);
  await page.getByRole("button", { name: "Turn on", exact: true }).click();
  expect(await sent(page)).toEqual([
    { type: "set_bait_enabled", id: "ssh-key", enabled: true },
  ]);
});

test("without the service only starting it is offered", async ({
  page,
}, info) => {
  await load(page, offline);
  await expect(page.getByRole("navigation")).toHaveCount(0);
  const start = page.getByRole("button", { name: "Start the service" });
  await page.screenshot({ path: info.outputPath("offline.png") });
  await page.evaluate(() => (window.fail = true));
  await start.click();
  await expect(page.getByText("Windows needs your permission")).toBeVisible();
  await expect(start).toBeEnabled();
  await page.evaluate((s) => window.emit({ ...s, revision: 2 }), base);
  await expect(page.getByRole("heading", { name: "Protected" })).toBeVisible();
  expect(await sent(page)).toEqual(["start_service"]);
});

test("an update is installed only after a second click", async ({
  page,
}, info) => {
  await load(page);
  await open(page, "Settings");
  const check = page.getByRole("button", { name: "Check for updates" });
  await check.click();
  await expect(page.getByText("is the latest version")).toBeVisible();
  await page.evaluate(() => (window.newer = "0.3.0"));
  await check.click();
  const install = page.getByRole("button", { name: "Install 0.3.0" });
  await expect(install).toBeVisible();
  await page.screenshot({ path: info.outputPath("update.png") });
  expect(await sent(page)).toEqual([]);
  await install.click();
  await expect.poll(() => sent(page)).toEqual(["install_update"]);
});

test("a part of Windows without a file opens and closes", async ({ page }) => {
  await load(page, {
    ...base,
    apps: [
      {
        ...base.apps[0],
        path: "",
        name: "Windows system",
        windows: true,
        can_block: false,
      },
      ...base.apps,
    ],
  });
  await open(page, "Apps");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await page.getByText("Show parts of Windows").click();
  await page.getByRole("searchbox").fill("windows system");
  const row = page.getByRole("button", { name: "Windows system" });
  await row.click();
  const sheet = page.getByRole("dialog");
  await expect(sheet).toBeVisible();
  await expect(sheet.getByText("Show in folder")).toHaveCount(0);
  await sheet.getByRole("button", { name: "Close" }).click();
  await expect(sheet).toHaveCount(0);
  await row.click();
  await page.keyboard.press("Escape");
  await expect(sheet).toHaveCount(0);
});

test("restore in history asks, then restores", async ({ page }) => {
  await load(page, {
    ...base,
    history: [entry(4, { fate: "quarantined", held: true })],
  });
  await open(page, "History");
  await page.getByRole("button", { name: "Restore", exact: true }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await page.getByRole("button", { name: "Restore and trust" }).click();
  expect(await sent(page)).toEqual([
    { type: "resolve_catch", id: 4, action: "allow" },
  ]);
});

for (const [width, height] of [
  [1120, 760],
  [720, 540],
])
  test(`overview never scrolls at ${width}`, async ({ page }) => {
    await page.setViewportSize({ width, height });
    const long = { process: "Long name ".repeat(9) + ".exe" };
    const recent = [1, 2, 3, 4, 5, 6].map((id) => entry(id, long));
    const old = entry(9, {
      process: "old.exe",
      at: Date.now() / 1000 - 8 * 86400,
    });
    const problem = (id) => ({
      title: "Problem " + id,
      detail: "Something to look at. ".repeat(6),
      tone: "warn",
      page: "Baits",
    });
    await load(page, {
      ...base,
      detail: "A long line about what is wrong. ".repeat(5),
      problems: [1, 2, 3, 4, 5, 6].map(problem),
      history: [...recent, old],
    });
    const spare = () =>
      page.locator("main").evaluate((m) => m.scrollHeight - m.clientHeight);
    expect(await spare()).toBe(0);
    await expect(page.getByText("old.exe")).toHaveCount(0);

    await load(page, {
      ...base,
      catch_alert: entry(1, { fate: "waiting", cmdline: "x ".repeat(900) }),
      waiting: 1,
    });
    expect(await spare()).toBe(0);
    await expect(
      page.getByRole("button", { name: "Trust", exact: true }),
    ).toBeInViewport();
  });

test("apps are one list that scrolls", async ({ page }) => {
  const apps = Array.from({ length: 60 }, (_, i) => ({
    ...base.apps[0],
    path: `C:\\x\\app${i}.exe`,
    name: `app${String(i).padStart(2, "0")}.exe`,
  }));
  await load(page, { ...base, apps });
  await open(page, "Apps");
  await expect(page.locator(".table li")).toHaveCount(60);
  const last = page.locator(".table li").last();
  await expect(last).not.toBeInViewport();
  await last.scrollIntoViewIfNeeded();
  await expect(last).toBeInViewport();
  await expect(page.getByRole("searchbox")).toBeInViewport();
});
