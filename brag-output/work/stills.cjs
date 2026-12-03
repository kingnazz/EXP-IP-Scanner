const { chromium } = require("playwright");
const path = require("path");
(async () => {
  const times = process.argv.slice(2).map(Number);
  const b = await chromium.launch();
  const p = await b.newPage({ viewport: { width: 1920, height: 1080 } });
  await p.goto("file://" + path.join(__dirname, "comp.html"));
  await p.evaluate(() => document.fonts.ready);
  for (const t of times) {
    await p.evaluate((t) => window.render(t), t);
    await p.screenshot({ path: path.join(__dirname, "stills", `t${t.toFixed(2)}.png`) });
  }
  await b.close();
})();
