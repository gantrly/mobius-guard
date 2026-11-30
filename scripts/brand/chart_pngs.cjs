// PNG copies of the light charts, for pages that cannot show SVG (PyPI).
//
// Usage:  npx -y -p playwright@1.58.2 -c 'NODE_PATH="$(npm root -g)" node scripts/brand/chart_pngs.cjs fortress-base'
//    or, with Playwright installed anywhere:  NODE_PATH=<its node_modules> node scripts/brand/chart_pngs.cjs PREFIX
// (then `npx playwright install chromium` once, if asked). Each docs/assets/<PREFIX>-*-light.svg
// becomes <PREFIX>-*.png at twice its size.

const fs = require('node:fs')
const path = require('node:path')
const { chromium } = require('playwright')

const assets = path.resolve(__dirname, '../../docs/assets')
const prefix = process.argv[2]
if (!prefix) throw new Error('usage: chart_pngs.cjs PREFIX')
// "fortress" must not also take "fortress-base-*": a prefix's charts are <prefix>-<name>-light.svg
// where <name> has no further prefix of another chart set.
const others = ['fortress-base'].filter((p) => p !== prefix && p.startsWith(prefix))

;(async () => {
  const browser = await chromium.launch()
  const page = await browser.newPage({ deviceScaleFactor: 2 })
  for (const name of fs.readdirSync(assets).sort()) {
    if (!name.startsWith(`${prefix}-`) || !name.endsWith('-light.svg')) continue
    if (others.some((p) => name.startsWith(`${p}-`))) continue
    const svg = fs.readFileSync(path.join(assets, name), 'utf8')
    const [, w, h] = svg.match(/width="(\d+)" height="(\d+)"/)
    await page.setViewportSize({ width: Number(w), height: Number(h) })
    await page.setContent(`<html><body style="margin:0">${svg}</body></html>`)
    const out = path.join(assets, name.replace('-light.svg', '.png'))
    fs.writeFileSync(out, await page.screenshot({ type: 'png', omitBackground: true }))
    console.log(out)
  }
  await browser.close()
})()
