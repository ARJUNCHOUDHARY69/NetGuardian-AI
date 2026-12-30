// Headless Chrome/Edge CDP Screenshot Script (Zero Dependencies, Node 24+)
// Captures 4 clean 1440x860 viewport screenshots directly into screenshots/

const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');

const BASE_URL = 'http://127.0.0.1:5000';
const OUT_DIR = path.join(__dirname, '..', 'screenshots');
fs.mkdirSync(OUT_DIR, { recursive: true });

const BROWSER_CANDIDATES = [
  'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
  'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
  'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
];
const BROWSER = BROWSER_CANDIDATES.find(p => fs.existsSync(p));
if (!BROWSER) throw new Error('Neither Chrome nor Edge found.');

const sleep = ms => new Promise(r => setTimeout(r, ms));

class CDPClient {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.id = 0;
    this.pending = new Map();
    this.consoleErrors = [];
    this.ready = new Promise((resolve, reject) => {
      this.ws.addEventListener('open', resolve);
      this.ws.addEventListener('error', reject);
    });
    this.ws.addEventListener('message', ev => {
      const msg = JSON.parse(ev.data);
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(msg.error.message));
        else resolve(msg.result);
      } else if (msg.method === 'Runtime.consoleAPICalled' && msg.params.type === 'error') {
        this.consoleErrors.push(msg.params.args.map(a => a.value || a.description || '').join(' '));
      } else if (msg.method === 'Runtime.exceptionThrown') {
        this.consoleErrors.push(msg.params.exceptionDetails?.text || 'Uncaught exception');
      }
    });
  }
  send(method, params = {}) {
    const id = ++this.id;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  async eval(expression) {
    const res = await this.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    return res?.result?.value;
  }
  async waitLoad() {
    for (let i = 0; i < 40; i++) {
      if ((await this.eval('document.readyState')) === 'complete') break;
      await sleep(150);
    }
    await sleep(600);
  }
  async screenshot(filename) {
    const res = await this.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false });
    fs.writeFileSync(path.join(OUT_DIR, filename), Buffer.from(res.data, 'base64'));
    console.log('SAVED:', filename, '(' + Math.round(Buffer.from(res.data, 'base64').length / 1024) + ' KB)');
  }
  close() { try { this.ws.close(); } catch (_) {} }
}

async function main() {
  const port = 9227;
  const userDataDir = path.join(require('os').tmpdir(), 'ng_cdp_' + Date.now());
  const proc = spawn(BROWSER, [
    '--headless=new',
    `--remote-debugging-port=${port}`,
    `--user-data-dir=${userDataDir}`,
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-gpu',
    '--window-size=1440,900',
    'about:blank',
  ], { stdio: 'ignore' });

  let targets = null;
  for (let i = 0; i < 30; i++) {
    try {
      const r = await fetch(`http://127.0.0.1:${port}/json/list`);
      targets = await r.json();
      if (targets.length) break;
    } catch (_) {}
    await sleep(250);
  }
  const pageTarget = targets.find(t => t.type === 'page') || targets[0];
  const cdp = new CDPClient(pageTarget.webSocketDebuggerUrl);
  await cdp.ready;
  await cdp.send('Page.enable');
  await cdp.send('Runtime.enable');
  await cdp.send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 900, deviceScaleFactor: 2, mobile: false });

  try {
    await cdp.send('Page.navigate', { url: `${BASE_URL}/` });
    await cdp.waitLoad();
    await cdp.screenshot('01_dashboard.png');

    await cdp.send('Page.navigate', { url: `${BASE_URL}/wifi/audit` });
    await cdp.waitLoad();
    await cdp.screenshot('02_wifi_audit.png');

    await cdp.send('Page.navigate', { url: `${BASE_URL}/wifi/?live=1` });
    await cdp.waitLoad();
    await cdp.screenshot('03_wifi_studio.png');

    await cdp.send('Page.navigate', { url: `${BASE_URL}/scan/` });
    await cdp.waitLoad();
    const latestId = await cdp.eval(`
      (() => {
        const nums = Array.from(document.querySelectorAll('a[href^="/scan/"]'))
          .map(a => parseInt(a.getAttribute('href').split('/')[2], 10))
          .filter(n => !isNaN(n));
        return nums.length ? Math.max(...nums) : null;
      })()
    `);
    if (latestId) {
      await cdp.send('Page.navigate', { url: `${BASE_URL}/scan/${latestId}` });
      await sleep(1400);
      await cdp.screenshot('04_scan_topology.png');
    }

    console.log('CONSOLE_ERRORS:', JSON.stringify(cdp.consoleErrors));
  } finally {
    cdp.close();
    proc.kill();
    try { fs.rmSync(userDataDir, { recursive: true, force: true }); } catch (_) {}
  }
}

main().catch(err => {
  console.error('CAPTURE_FAILED:', err);
  process.exit(1);
});
