const { chromium } = require("playwright");
const path = require("path"); const fs = require("fs");
(async () => {
  const FPS = 30, DUR = 48, N = FPS * DUR;
  const out = path.join(__dirname, "render"); fs.mkdirSync(out, { recursive: true });
  const b = await chromium.launch();
  const p = await b.newPage({ viewport: { width: 1920, height: 1080 } });
  await p.goto("file://" + path.join(__dirname, "comp.html"));
  await p.evaluate(() => document.fonts.ready);
  for (let i = 0; i < N; i++) {
    await p.evaluate((t) => window.render(t), i / FPS);
    await p.screenshot({ path: path.join(out, `${String(i).padStart(4, "0")}.png`) });
    if (i % 100 === 0) console.log(i);
  }
  await b.close();
})();
