const fs = require('fs');
const path = require('path');
const { BrowserWindow } = require('electron');
const { workDir } = require('./config');

function shotsDir() {
  return path.join(workDir(), 'screenshots');
}

// Renders a URL offscreen and saves a PNG screenshot; returns the file path
async function captureUrl(rawUrl) {
  let url;
  try {
    url = new URL(rawUrl.trim());
  } catch (err) {
    throw new Error('Invalid URL');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new Error('Only http(s) URLs can be screenshotted');
  }

  fs.mkdirSync(shotsDir(), { recursive: true });
  const win = new BrowserWindow({
    width: 1280,
    height: 900,
    show: false,
    webPreferences: {
      sandbox: true,
      nodeIntegration: false,
      contextIsolation: true,
      images: true,
    },
  });

  try {
    // Ignore cert errors for lab/self-signed targets
    win.webContents.on('certificate-error', (event, u, e, c, cb) => {
      event.preventDefault();
      cb(true);
    });
    const loaded = win.loadURL(url.href);
    const timeout = new Promise((resolve) => setTimeout(resolve, 12000));
    await Promise.race([loaded.catch(() => {}), timeout]);
    await new Promise((resolve) => setTimeout(resolve, 1500));   // let it paint

    const image = await win.webContents.capturePage();
    const png = image.toPNG();
    const file = path.join(shotsDir(), `${url.host.replace(/[:]/g, '_')}-${Date.now()}.png`);
    fs.writeFileSync(file, png);
    return { path: file, host: url.host, dataUrl: `data:image/png;base64,${png.toString('base64')}` };
  } finally {
    win.destroy();
  }
}

module.exports = { captureUrl };
