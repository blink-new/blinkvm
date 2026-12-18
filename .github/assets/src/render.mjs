// Renders the README images from readme-art.html at 2x: node render.mjs <html> <outdir>
import { chromium } from "playwright";
const [src, out] = process.argv.slice(2);
const browser = await chromium.launch();
for (const theme of ["light", "dark"]) {
  const page = await browser.newPage({ deviceScaleFactor: 2, viewport: { width: 900, height: 1200 } });
  await page.goto(`file://${src}#${theme}`, { waitUntil: "networkidle" });
  await page.evaluate(() => document.fonts.ready);
  for (const id of ["hero", "bench", "arch", "ci", "btn-start", "btn-docs", "social"]) {
    await page.locator(`#${id}`).screenshot({ path: `${out}/readme-${id}-${theme}.png`, omitBackground: true });
  }
  await page.close();
}
await browser.close();
