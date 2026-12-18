// Renders the README images from readme-art.html at 2x: node render.mjs <html> <outdir>
import { chromium } from "playwright";
const [src, out] = process.argv.slice(2);
const browser = await chromium.launch();
for (const theme of ["light", "dark"]) {
  const page = await browser.newPage({ deviceScaleFactor: 2, viewport: { width: 900, height: 1200 } });
  await page.goto(`file://${src}#${theme}`, { waitUntil: "networkidle" });
  await page.evaluate(() => document.fonts.ready);
  for (const id of ["hero", "bench", "arch", "ci", "btn-start", "btn-docs"]) {
    await page.locator(`#${id}`).screenshot({ path: `${out}/readme-${id}-${theme}.png`, omitBackground: true });
  }
  if (theme === "dark") {
    // Social preview: exactly 640x320 CSS px at 2x = 1280x640.
    const box = await page.locator("#social").boundingBox();
    await page.screenshot({ path: `${out}/social-preview.png`, clip: { x: box.x, y: box.y, width: 640, height: 320 } });
  }
  await page.close();
}
await browser.close();
