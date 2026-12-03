// Capture real EXP IP Scanner footage against the built-in fictional demo
// network, with a fake clock so every frame is deterministic.
//   npm run build && npm run preview &   then   node capture.cjs
const { chromium } = require("playwright");
const fs = require("fs");
const path = require("path");

const OUT = path.join(__dirname, "frames");
const FPS = 30;
const STEP = 1000 / FPS;

(async () => {
  fs.mkdirSync(path.join(OUT, "scan"), { recursive: true });
  fs.mkdirSync(path.join(OUT, "watch"), { recursive: true });
  const browser = await chromium.launch();
  const context = await browser.newContext({
    viewport: { width: 1180, height: 780 },
    deviceScaleFactor: 2,
    reducedMotion: "reduce",
    colorScheme: "dark",
    acceptDownloads: true,
  });
  await context.grantPermissions(["clipboard-read", "clipboard-write"], { origin: "http://localhost:4173" });
  await context.addInitScript(() => {
    localStorage.setItem("exp-ip-scanner-settings", JSON.stringify({ theme: "dark" }));
    localStorage.setItem("exp-ip-scanner-theme", "dark");
  });
  const page = await context.newPage();
  await page.clock.install({ time: new Date("2026-12-03T10:00:00Z") });
  await page.goto("http://localhost:4173/", { waitUntil: "networkidle" });
  await page.clock.runFor(1500);
  await page.waitForTimeout(300);
  await page.locator("#scan-target").waitFor();

  const settle = async (ms = 300) => { await page.clock.runFor(ms); await page.waitForTimeout(160); };
  const resetScroll = () => page.evaluate(() => document.querySelectorAll("*").forEach((e) => { if (e.scrollLeft) e.scrollLeft = 0; }));
  const shot = (name) => page.screenshot({ path: path.join(OUT, `${name}.png`) });
  const box = async (loc) => {
    const b = await loc.boundingBox();
    return b && { x: b.x, y: b.y, w: b.width, h: b.height };
  };
  const meta = {};
  meta.scanButton = await box(page.locator('form button[type="submit"]'));
  await shot("ready");

  // --- The scan, streamed ---------------------------------------------------
  await page.locator('form button[type="submit"]').click();
  for (let i = 0; i < 4.4 * FPS; i++) {
    await page.waitForTimeout(40);
    await page.screenshot({ path: path.join(OUT, "scan", `${String(i).padStart(4, "0")}.png`) });
    await page.clock.runFor(STEP);
  }
  await settle(2000);
  await page.mouse.move(1, 1);
  await shot("done");

  meta.summary = await box(page.locator(`[aria-label="Network summary"]`).first());
  meta.copySummary = await box(page.locator(`[aria-label="Copy network summary"]`).first());
  meta.picker = await box(page.locator("button", { hasText: "Ethernet" }).first());
  meta.search = await box(page.getByPlaceholder(/search/i));
  meta.vendorHead = await box(page.locator("thead th", { hasText: /manufacturer/i }).first());
  meta.watch = await box(page.locator("button", { hasText: "Watch" }).first());
  meta.exportBtn = await box(page.locator("button", { hasText: "Export" }).first());

  // --- Adapter picker ---------------------------------------------------------
  await page.locator("button", { hasText: "Ethernet" }).first().click();
  await settle();
  await page.mouse.move(1, 1);
  await shot("picker");
  meta.pickerMenu = await box(page.locator(`[aria-label="Network adapters"]`).first());
  await page.keyboard.press("Escape");
  await settle();

  // --- Copy the network summary --------------------------------------------
  await page.locator(`[aria-label="Copy network summary"]`).first().click();
  await settle(250);
  await page.mouse.move(1, 1);
  await shot("summary-copied");
  meta.toastSummary = await box(page.getByRole("status").last()).catch(() => null);
  await settle(8000);

  // --- Search, typed ----------------------------------------------------------
  const search = page.getByPlaceholder(/search/i);
  await search.click();
  for (const [i, text] of ["R", "RD", "RDP"].entries()) {
    await search.fill(text);
    await settle(200);
    await shot(`search${i + 1}`);
  }
  meta.searchRows = await page.locator("tbody tr").count();
  await page.locator(`[aria-label="Clear search"]`).first().click();
  await settle();
  await page.mouse.move(1, 1);
  await page.locator("body").press("Escape");
  await settle();

  // --- Export CSV -------------------------------------------------------------
  const dl = page.waitForEvent("download").catch(() => null);
  await page.locator("button", { hasText: "Export" }).first().click();
  await settle(250);
  await dl;
  await page.mouse.move(1, 1);
  await resetScroll();
  await shot("exported");
  meta.toastExport = await box(page.getByRole("status").last()).catch(() => null);
  await settle(8000);

  // --- Watch Mode -------------------------------------------------------------
  await page.locator("button", { hasText: "Watch" }).first().click();
  await page.mouse.move(1, 1);
  await resetScroll();
  for (let i = 0; i < 4.0 * FPS; i++) {
    await page.waitForTimeout(40);
    await page.screenshot({ path: path.join(OUT, "watch", `${String(i).padStart(4, "0")}.png`) });
    await page.clock.runFor(STEP);
  }
  meta.watchStatus = await box(page.getByText(/watching every/i).first()).catch(() => null);
  await page.locator("button", { hasText: "Watching" }).first().click();
  await settle(6000);

  // --- Right-click menu -------------------------------------------------------
  await resetScroll();
  await settle(100);
  const fs01 = page.locator("tbody tr", { hasText: "fs01.exp.local" }).first();
  const fb = await fs01.boundingBox();
  meta.rightClickAt = { x: fb.x + 360, y: fb.y + fb.height / 2 };
  await page.mouse.click(meta.rightClickAt.x, meta.rightClickAt.y, { button: "right" });
  await settle();
  await page.getByRole("menu").waitFor({ timeout: 5000 });
  await page.mouse.move(1, 1);
  await settle(100);
  await shot("menu");
  const rdp = page.getByRole("menuitem").filter({ hasText: /remote desktop/i }).first();
  meta.rdp = await box(rdp);
  await rdp.hover();
  await settle(100);
  await shot("menu-rdp");
  await page.keyboard.press("Escape");
  await settle();

  // --- Device details drawer --------------------------------------------------
  const dc = page.locator("tbody tr", { hasText: "dc01.exp.local" }).first();
  meta.dcRow = await box(dc);
  await dc.dblclick({ position: { x: 300, y: 14 } });
  await settle();
  await page.getByRole("complementary").waitFor({ timeout: 5000 });
  await page.mouse.move(1, 1);
  await settle(100);
  await shot("drawer");
  meta.drawer = await box(page.getByRole("complementary"));

  for (const host of ["192.168.50.26", "fs01.exp.local"]) {
    meta[host] = await box(page.locator("tbody tr", { hasText: host }).first());
  }
  fs.writeFileSync(path.join(OUT, "meta.json"), JSON.stringify(meta, null, 2));
  await browser.close();
  console.log(JSON.stringify(meta));
})();
