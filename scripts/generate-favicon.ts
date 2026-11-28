import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';

import { chromium } from '@playwright/test';

const root = resolve(import.meta.dirname, '..');
const sourcePath = resolve(root, 'public/logo.svg');
const faviconPath = resolve(root, 'public/favicon.ico');
const appleTouchIconPath = resolve(root, 'public/apple-touch-icon.png');
const socialCardPath = resolve(root, 'public/social-card.jpg');
const socialCardSha256 = '6b34a61813bdc7caea5f88ba05b6b1a3e1c19ae37ba891dbca4e7f622e98313f';
const displayFontPath = resolve(
  root,
  'node_modules/@fontsource-variable/bricolage-grotesque/files/bricolage-grotesque-latin-wght-normal.woff2',
);
const sizes = [16, 32, 48, 64, 128, 256] as const;
const checking = process.argv.includes('--check');

function encodeIco(images: readonly Buffer[]): Buffer {
  const directory = Buffer.alloc(6 + images.length * 16);
  directory.writeUInt16LE(0, 0);
  directory.writeUInt16LE(1, 2);
  directory.writeUInt16LE(images.length, 4);
  let imageOffset = directory.length;
  for (const [index, image] of images.entries()) {
    const size = sizes[index];
    if (size === undefined)
      throw new Error('Favicon image count does not match its size list.');
    const entryOffset = 6 + index * 16;
    directory[entryOffset] = size === 256 ? 0 : size;
    directory[entryOffset + 1] = size === 256 ? 0 : size;
    directory[entryOffset + 2] = 0;
    directory[entryOffset + 3] = 0;
    directory.writeUInt16LE(1, entryOffset + 4);
    directory.writeUInt16LE(32, entryOffset + 6);
    directory.writeUInt32LE(image.length, entryOffset + 8);
    directory.writeUInt32LE(imageOffset, entryOffset + 12);
    imageOffset += image.length;
  }
  return Buffer.concat([directory, ...images]);
}

async function writeOrCheck(path: string, value: Buffer): Promise<void> {
  if (checking) {
    const committed = await readFile(path);
    if (!committed.equals(value)) {
      throw new Error(`${path.slice(root.length + 1)} is not current.`);
    }
  } else {
    await writeFile(path, value);
  }
}

const [svg, displayFont, wordmark, flecks] = await Promise.all([
  readFile(sourcePath),
  readFile(displayFontPath),
  readFile(resolve(root, 'public/wordmark.svg')),
  readFile(resolve(root, 'public/confetti.svg')),
]);
const imageUrl = (image: Buffer) => 'data:image/svg+xml;base64,' + image.toString('base64');
const iconDocument =
  '<style>html,body,.tile,img{display:block;margin:0;width:100%;height:100%;background:transparent}</style><div class="tile"><img alt="" src="' +
  imageUrl(svg) +
  '"></div>';
const sourceUrl = `data:image/svg+xml;base64,${svg.toString('base64')}`;
const displayFontUrl = `data:font/woff2;base64,${displayFont.toString('base64')}`;

const browser = await chromium.launch({ headless: true });
const images: Buffer[] = [];
let appleTouchIcon: Buffer;
let socialCard: Buffer;
try {
  for (const size of sizes) {
    const page = await browser.newPage({
      deviceScaleFactor: 1,
      viewport: { height: size, width: size },
    });
    await page.setContent(iconDocument);
    images.push(
      await page.locator('.tile').screenshot({
        animations: 'disabled',
        omitBackground: true,
        type: 'png',
      }),
    );
    await page.close();
  }
  const iconPage = await browser.newPage({
    deviceScaleFactor: 1,
    viewport: { height: 180, width: 180 },
  });
  await iconPage.setContent(iconDocument);
  appleTouchIcon = await iconPage.locator('.tile').screenshot({
    animations: 'disabled',
    omitBackground: true,
    type: 'png',
  });
  await iconPage.close();

  const socialPage = await browser.newPage({
    deviceScaleFactor: 1,
    viewport: { height: 630, width: 1200 },
  });
  await socialPage.setContent(`
    <style>
      @font-face{font-family:Bricolage;src:url('${displayFontUrl}') format('woff2');font-weight:200 800}
      *{box-sizing:border-box}html,body{margin:0;background:#faf7ee}
      .card{display:grid;grid-template-rows:auto 1fr auto;width:1200px;height:630px;padding:55px 70px 48px;overflow:hidden;background:#faf7ee url('${imageUrl(flecks)}') repeat;background-size:292px 191px;color:#18342c;font-family:Bricolage, sans-serif}
      header{display:flex;align-items:center;gap:17px;padding-bottom:25px;border-bottom:2px solid #c6cbb6}
      .mark{width:66px;height:66px}.word{width:222px;height:auto}
      main{display:flex;align-items:center;gap:34px;margin:0}
      h1{margin:0;font-size:111px;font-weight:720;line-height:.96;letter-spacing:-6px}p{width:620px;margin:28px 0 0;font-size:30px;line-height:1.26}
      .diagram{width:368px;height:198px;flex:none}footer{border-top:2px solid #c6cbb6;padding-top:19px;font-size:23px;color:#176953}
    </style><div class="card"><header><img alt="" class="mark" src="${sourceUrl}"><img class="word" alt="ZoneSkein" src="${imageUrl(wordmark)}"></header>
    <main><div><h1>Untangle DNS.</h1><p>Look up records, check signatures<br>and compare changes.</p></div>
    <svg class="diagram" viewBox="0 0 350 190" fill="none" xmlns="http://www.w3.org/2000/svg"><g stroke-width="4"><path d="M8 10v75" stroke="#176953"/><path d="M8 10c0 18 29 22 72 22h71" stroke="#176953"/><path d="M8 42c0 34 29 54 72 54h71" stroke="#ad4934"/><path d="M8 85c0 45 26 77 72 77h71" stroke="#765286"/></g><g fill="#176953"><circle cx="151" cy="32" r="5"/><circle cx="151" cy="96" r="5" fill="#ad4934"/><circle cx="151" cy="162" r="5" fill="#765286"/></g><g font-family="Bricolage,sans-serif" font-weight="650" font-size="37"><text x="177" y="44" fill="#176953">A</text><text x="177" y="108" fill="#ad4934">MX</text><text x="177" y="174" fill="#765286">TXT</text></g></svg></main>
    <footer>www.zoneskein.com</footer></div>
  `);
  await socialPage.evaluate(() => document.fonts.ready);
  socialCard = await socialPage.locator('.card').screenshot({
    animations: 'disabled',
    quality: 88,
    type: 'jpeg',
  });
  await socialPage.close();
} finally {
  await browser.close();
}

const ico = encodeIco(images);
await Promise.all([
  writeOrCheck(faviconPath, ico),
  writeOrCheck(appleTouchIconPath, appleTouchIcon),
]);

let reportedSocialCard = socialCard;
if (checking) {
  reportedSocialCard = await readFile(socialCardPath);
  const digest = createHash('sha256').update(reportedSocialCard).digest('hex');
  if (digest !== socialCardSha256)
    throw new Error('public/social-card.jpg does not match its reviewed canonical asset.');
} else {
  await writeFile(socialCardPath, socialCard);
}

const action = checking ? 'Verified' : 'Generated';
for (const [name, asset] of [
  ['public/favicon.ico', ico],
  ['public/apple-touch-icon.png', appleTouchIcon],
] as const) {
  const digest = createHash('sha256').update(asset).digest('hex');
  process.stdout.write(
    `${action} ${name} (${String(asset.length)} octets, sha256-${digest}).\n`,
  );
}
process.stdout.write(
  `${action} public/social-card.jpg (${String(reportedSocialCard.length)} octets, sha256-${createHash('sha256').update(reportedSocialCard).digest('hex')}).\n`,
);
