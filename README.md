# QRGuard+

A **static, privacy-first web app** that scans QR codes **in your browser** and analyzes decoded URLs **offline** with simple, explainable rules. No servers. Works offline after first load via a Service Worker.

## Features
- 100% client-side: HTML + CSS + vanilla JS
- QR decoding with local **Nimiq qr-scanner** (no network)
- Two modes: **Live camera** and **Upload image**
- Offline **risk scoring engine** (0–100) with transparent reasons
- **Works offline** after first visit (pre-cache via `sw.js`)
- **GitHub Pages**-friendly

## Quick Start (Local)
Option A (double-click):
1. Replace placeholders in `lib/` with real files (see below).
2. Open `index.html` in your browser.

Option B (recommended, local server):
```bash
python3 -m http.server 8080
# then open http://localhost:8080
```

> Camera access usually requires HTTPS or `http://localhost`. For plain `file://` tabs, the **Upload Image** mode works.

## Getting the QR Library (one-time)
This repo ships **placeholders** for the QR library. Download the real files and place them locally **before scanning**:

- Download **qr-scanner.min.js** → save to `./lib/qr-scanner.min.js`  
  Exact URL: `https://unpkg.com/qr-scanner@1.4.2/qr-scanner.min.js`

- Download **qr-scanner-worker.min.js** → save to `./lib/qr-scanner-worker.min.js`  
  Exact URL: `https://unpkg.com/qr-scanner@1.4.2/qr-scanner-worker.min.js`

No other network requests are made by this app.

## Samples (QR images)
We include a local generator at `samples/generate.html` (no internet). Open it and **Right‑click → Save image as…** for each of the following strings:

1. `https://example.com`
2. `http://192.168.1.10/login`
3. `https://bit.ly/something`
4. `https://xn--pple-43d.com`
5. `data:text/html;base64,PGh0bWw+`

## Risk Scoring (offline rules)
- **Schemes**: only `http/https` are normal. `data:`, `file:`, `javascript:`, `ws:`, `ftp:` → **high risk**.
- **Host**: IP literals (IPv4/IPv6) and encoded IPs → **risk**. Punycode/IDN (`xn--`) → **caution**. Shorteners (`bit.ly`, `t.co`, `tinyurl.com`, `is.gd`, `goo.gl`, `buff.ly`, `ow.ly`) → **caution**.
- **Path/Query**: Invisible zero-width chars, mixed-script homoglyph suspicion → **caution**. Keywords (`login, verify, reset, bank, wallet, pay, kyc, prize`) → **caution/risk**. Tracking params (`utm_*`, `gclid`, `fbclid`, `ref`) → **privacy caution**.
- **Score → Level**: `75–100` Safe, `40–74` Caution, `0–39` Risky.

## Deploy to GitHub Pages
1. Create a new repo (e.g., `qrguard-plus`).
2. Add / commit / push all files.
3. In **Settings → Pages**, choose:
   - **Branch**: `main` (or `master`)
   - **Folder**: `/` (root) or `/docs` if you moved files there
4. Click **Save**. Wait 1–3 minutes for Pages to publish.
5. Open the shown URL. (Use **https** so the camera works.)

## Privacy
All decoding and analysis happen **on-device**. No data leaves your browser.

## Troubleshooting
- **Camera blocked / no prompt**: Use HTTPS (Pages URL) or `http://localhost`. Otherwise use **Upload Image**.
- **Black video / error**: Another app may be using the camera. Close it and retry.
- **Permission denied**: Check Site Settings → Camera. You can still use **Upload Image**.
- **No scan happening**: Ensure `lib/qr-scanner.min.js` and `lib/qr-scanner-worker.min.js` are the **real files**, not placeholders.
- **Offline not working**: Visit once online so `sw.js` can pre-cache. Then try again offline.

---

### Developer Notes
- Update the cache version in `sw.js` when files change.
- Test engine quickly in DevTools:
  ```js
  QRGuardTest();
  ```


### One‑click helper to grab the QR library
Open `lib/fetch-libs.html` while online and click **Fetch Files**. Move the downloaded files into `lib/`.
