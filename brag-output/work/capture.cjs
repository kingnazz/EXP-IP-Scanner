// Capture real EXP IP Scanner footage against the built-in fictional demo
// network, frame by frame, with a fake clock so every frame is deterministic.
const { chromium } = require("playwright");
const fs = require("fs");
const path = require("path");

const OUT = path.join(__dirname, "frames");
const FPS = 30;
const STEP = 1000 / FPS;

(async () => {
  const browser = await chromium.launch();
  const context = await browser.newContext({
    viewport: { width: 1180, height: 780 },
    deviceScaleFactor: 2,
    reducedMotion: "reduce",
    colorScheme: "dark",
  });
  await context.addInitScript(() => {
    localStorage.setItem("exp-ip-scanner-settings", JSON.stringify({ theme: "dark" }));
    localStorage.setItem("exp-ip-scanner-theme", "dark");
  });
  const page = await context.newPage();
  await page.clock.install({ time: new Date("2026-12-03T10:00:00Z") });
  await page.goto("http://localhost:4173/", { waitUntil: "networkidle" });
  await page.clock.runFor(1500); // public IP lookup etc.
  await page.waitForTimeout(300);
  await page.locator("#scan-target").waitFor();

  const box = async (loc) => {
    const b = await loc.boundingBox();
    return b && { x: b.x, y: b.y, w: b.width, h: b.height };
  };
  const meta = {};
  meta.scanButton = await box(page.locator('form button[type="submit"]'));
  await page.screenshot({ path: path.join(OUT, "ready.png") });

  // --- The scan, streamed ---------------------------------------------------
  await page.locator('form button[type="submit"]').click();
  const scanFrames = 4.4 * FPS;
  for (let i = 0; i < scanFrames; i++) {
    await page.waitForTimeout(40);
    await page.screenshot({ path: path.join(OUT, "scan", `${String(i).padStart(4, "0")}.png`) });
    await page.clock.runFor(STEP);
  }
  await page.clock.runFor(2000);
  await page.waitForTimeout(300);
  await page.screenshot({ path: path.join(OUT, "done.png") });

  meta.status = await box(page.locator("text=devices found").first());
  meta.xerox = await box(page.locator("tbody tr", { hasText: "192.168.50.26" }).first());
  meta.dcRow = await box(page.locator("tbody tr", { hasText: "dc01.exp.local" }).first());
  meta.fsRow = await box(page.locator("tbody tr", { hasText: "fs01.exp.local" }).first());
  meta.printerRow = await box(page.locator("tbody tr", { hasText: "192.168.50.25" }).first());
  meta.vendorHead = await box(page.locator("thead th", { hasText: /manufacturer/i }).first());
  meta.servicesHead = await box(page.locator("thead th").last());

  // --- Right-click menu -----------------------------------------------------
  const fs01 = page.locator("tbody tr", { hasText: "fs01.exp.local" }).first();
  const fb = await fs01.boundingBox();
  meta.rightClickAt = { x: fb.x + 360, y: fb.y + fb.height / 2 };
  await page.mouse.click(meta.rightClickAt.x, meta.rightClickAt.y, { button: "right" });
  await page.clock.runFor(300);
  await page.getByRole("menu").waitFor({ timeout: 5000 });
  await page.waitForTimeout(250);
  await page.mouse.move(1, 1);
  await page.waitForTimeout(100);
  await page.screenshot({ path: path.join(OUT, "menu.png") });
  meta.menu = await box(page.getByRole("menu"));
  const items = page.getByRole("menuitem");
  meta.menuItems = [];
  for (let i = 0; i < (await items.count()); i++) {
    meta.menuItems.push({ text: (await items.nth(i).innerText()).trim(), ...(await box(items.nth(i))) });
  }
  const rdp = items.filter({ hasText: /remote desktop/i }).first();
  meta.rdp = await box(rdp);
  await rdp.hover();
  await page.waitForTimeout(150);
  await page.screenshot({ path: path.join(OUT, "menu-rdp.png") });

  fs.writeFileSync(path.join(OUT, "meta.json"), JSON.stringify(meta, null, 2));
  await browser.close();
  console.log(JSON.stringify(meta, null, 1));
})();
