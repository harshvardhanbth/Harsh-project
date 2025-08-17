/* QRGuard+ — All logic is client-side, vanilla JS.
   Uses Nimiq's qr-scanner (local) to decode QR via WebWorker.
   Reference (no network used at runtime): https://github.com/nimiq/qr-scanner
*/
(() => {
  const els = {
    video: document.getElementById('preview'),
    btnStart: document.getElementById('btnStart'),
    btnStop: document.getElementById('btnStop'),
    fileInput: document.getElementById('fileInput'),
    status: document.getElementById('status'),
    resultCard: document.getElementById('resultCard'),
    badge: document.getElementById('badge'),
    decoded: document.getElementById('decoded'),
    analysisWrap: document.getElementById('analysisWrap'),
    score: document.getElementById('score'),
    reasons: document.getElementById('reasons'),
    btnCopy: document.getElementById('btnCopy'),
    btnDownload: document.getElementById('btnDownload'),
    btnReset: document.getElementById('btnReset'),
  };

  // Set worker path for local worker
  // Integration details require this:
  // QrScanner.WORKER_PATH = './lib/qr-scanner-worker.min.js';
  if (window.QrScanner) {
    QrScanner.WORKER_PATH = './lib/qr-scanner-worker.min.js';
  }

  let scanner = null;
  let lastAnalysisText = '';

  // --- Service Worker (offline) ---
  if ('serviceWorker' in navigator) {
    window.addEventListener('load', () => {
      navigator.serviceWorker.register('./sw.js').catch(console.warn);
    });
  }

  // --- Camera helpers ---
  async function startCamera() {
    try {
      if (!window.QrScanner) throw new Error('QR library not found.');
      if (scanner) await stopCamera();
      scanner = new QrScanner(els.video, onDecode, { preferredCamera: 'environment' });
      await scanner.start();
      els.status.textContent = 'Camera running. Point it at a QR code.';
    } catch (e) {
      console.warn(e);
      els.status.textContent = 'Camera unavailable or permission denied. Use "Upload Image" instead.';
    }
  }

  async function stopCamera() {
    try {
      if (scanner) { await scanner.stop(); scanner.destroy(); scanner = null; }
      els.status.textContent = 'Camera stopped.';
    } catch (e) { console.warn(e); }
  }

  document.addEventListener('visibilitychange', () => {
    if (document.hidden) stopCamera();
  });

  // --- Decoding from upload ---
  async function decodeFromFile(file) {
    if (!file) return;
    try {
      els.status.textContent = 'Decoding image…';
      const result = await QrScanner.scanImage(file, { returnDetailedScanResult: true });
      onDecode(result.data || result);
    } catch (e) {
      console.warn(e);
      els.status.textContent = 'Could not decode the QR image.';
    }
  }

  // --- Decode callback ---
  function onDecode(text) {
    els.resultCard.classList.remove('hidden');
    els.decoded.textContent = text;
    analyzeIfUrl(text);
  }

  // --- URL Risk Scoring Engine ---
  // Weights & thresholds (clear constants with simple justifications)
  const RULES = {
    SCHEME_HIGH_RISK: 35, // non-http(s) schemes often execute or exfiltrate (e.g., data:, javascript:, file:)
    IP_HOST: 20,          // IP literals obscure destination (esp. LAN phishing)
    ENCODED_IP: 20,       // hex/decimal encoded IPs conceal host
    PUNYCODE: 15,         // IDN may spoof via lookalikes
    SHORTENER: 10,        // shorteners hide final destination
    INVISIBLE_CHARS: 10,  // zero-width chars hide malicious parts
    HOMOGLYPH: 10,        // mixed-script hostname suspicion
    SUSPICIOUS_KEYWORD: 15,// login/verify/bank etc. invite deception
    TRACKING_PARAMS: 5,   // privacy risk only
  };
  const THRESHOLDS = {
    SAFE: 75,
    CAUTION: 40
  };

  const SHORTENERS = new Set(['bit.ly','t.co','tinyurl.com','is.gd','goo.gl','buff.ly','ow.ly']);

  function analyzeIfUrl(text) {
    let isUrl = false;
    let url;
    try {
      url = new URL(text);
      isUrl = (url.protocol === 'http:' || url.protocol === 'https:');
    } catch (_) {
      // Try parse non-http schemes for messaging
      try { url = new URL(text); } catch(e) {}
    }

    const reasons = [];
    let score = 100;

    if (!url) {
      setBadge('Not a URL', 'risky');
      els.analysisWrap.classList.add('hidden');
      lastAnalysisText = buildReport(text, null, score, reasons, 'Not a URL');
      return;
    }

    // Scheme checks
    const scheme = url.protocol.replace(':','');
    const riskySchemes = new Set(['data','file','javascript','ws','wss','ftp']);
    if (scheme !== 'http' && scheme !== 'https') {
      reasons.push(`Scheme “${scheme}:” is high risk because it may execute code, access local files, or exfiltrate data.`);
      score -= RULES.SCHEME_HIGH_RISK;
    }
    if (riskySchemes.has(scheme)) {
      reasons.push(`Scheme “${scheme}:” is discouraged in QR links.`);
      score -= 5; // small extra nudge
    }

    // Host checks
    const host = url.hostname || '';
    if (isIpLiteral(host)) {
      reasons.push('Host is an IP address (IPv4/IPv6). Attackers may use IPs to hide the real site.');
      score -= RULES.IP_HOST;
    }
    if (looksEncodedIp(host)) {
      reasons.push('Host looks like an encoded IP (hex/decimal). This can conceal the true destination.');
      score -= RULES.ENCODED_IP;
    }
    if (host.includes('xn--')) {
      reasons.push('Punycode/IDN detected (xn--). Internationalized domains can spoof lookalike brands.');
      score -= RULES.PUNYCODE;
    }
    if (SHORTENERS.has(host.toLowerCase())) {
      reasons.push('Known URL shortener detected. Short links hide the final destination.');
      score -= RULES.SHORTENER;
    }

    // Path & query checks
    const pathPlus = (url.pathname || '') + (url.search || '') + (url.hash || '');
    if (/[\u200B-\u200D\uFEFF]/u.test(pathPlus) || /[\u200B-\u200D\uFEFF]/u.test(host)) {
      reasons.push('Invisible zero-width characters found. These can conceal malicious text.');
      score -= RULES.INVISIBLE_CHARS;
    }
    if (hasMixedScripts(host)) {
      reasons.push('Hostname appears to mix Latin with other scripts (homoglyph suspicion).');
      score -= RULES.HOMOGLYPH;
    }

    const susWords = ['login','verify','reset','bank','wallet','pay','kyc','prize'];
    if (new RegExp(`\\b(${susWords.join('|')})\\b`,'i').test(pathPlus)) {
      // If host doesn’t look like the same intent (very simple heuristic)
      if (!/paypal|bank|google|apple|amazon|microsoft|paytm|phonepe|upi|wallet/i.test(host)) {
        reasons.push('Suspicious action keywords present in the path or parameters (e.g., login/verify/bank) but the host does not match that intent.');
        score -= RULES.SUSPICIOUS_KEYWORD;
      } else {
        reasons.push('Sensitive action keywords present — be cautious even if host seems legitimate.');
        score -= Math.floor(RULES.SUSPICIOUS_KEYWORD/2);
      }
    }

    // Tracking parameters
    for (const [k,_v] of url.searchParams.entries()) {
      if (k.toLowerCase().startsWith('utm_') || /^(gclid|fbclid|ref)$/i.test(k)) {
        reasons.push('Tracking parameters detected (utm_*, gclid, fbclid, ref). This is a privacy concern.');
        score -= RULES.TRACKING_PARAMS;
        break;
      }
    }

    // Clamp score
    score = Math.max(0, Math.min(100, score));

    // Map to badge
    let level = 'Safe';
    let cls = 'safe';
    if (score < THRESHOLDS.CAUTION) { level = 'Risky'; cls = 'risky'; }
    else if (score < THRESHOLDS.SAFE) { level = 'Caution'; cls = 'caution'; }

    setBadge(level, cls);
    els.analysisWrap.classList.remove('hidden');
    els.score.textContent = `${score}/100`;
    els.reasons.innerHTML = reasons.length ? reasons.map(r => `<li>${escapeHtml(r)}</li>`).join('') : '<li>No rules triggered.</li>';

    lastAnalysisText = buildReport(text, url, score, reasons, level);
  }

  function setBadge(text, cls){
    els.badge.className = 'badge ' + (cls||'');
    els.badge.textContent = text;
  }

  // --- Helpers ---
  function isIpLiteral(host){
    // IPv4 dotted or IPv6
    const ipv4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;
    const ipv6 = /^\[?[A-Fa-f0-9:]+\]?$/;
    return ipv4.test(host) || (host.includes(':') && ipv6.test(host));
  }
  function looksEncodedIp(host){
    // hex IPv4 like 0x7f.0x0.0x0.0x1 or full decimal 3232235777, or octal-ish patterns
    if (/^(?:0x[0-9a-f]+\.){4}[0-9a-fx]+$/i.test(host)) return true;
    if (/^\d{8,}$/.test(host)) return true; // long decimal could be packed IPv4
    return false;
  }
  function hasMixedScripts(host){
    // Very simple mixed-script detector: Latin + (Cyrillic or Greek) in hostname
    const latin = /[A-Za-z]/;
    const cyr = /[\u0400-\u04FF]/u;
    const grk = /[\u0370-\u03FF]/u;
    return (latin.test(host) && (cyr.test(host) || grk.test(host)));
  }
  function escapeHtml(s){
    return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  }

  function buildReport(raw, url, score, reasons, level){
    const lines = [];
    lines.push('QRGuard+ Analysis Report');
    lines.push('========================');
    lines.push('Decoded content:');
    lines.push(raw);
    lines.push('');
    if (url){
      lines.push(`URL: ${url.toString()}`);
      lines.push(`Score: ${score}/100`);
      lines.push(`Level: ${level}`);
      lines.push('');
      lines.push('Triggered Rules:');
      if (reasons.length) reasons.forEach((r,i)=>lines.push(` ${i+1}. ${r}`));
      else lines.push(' (none)');
    } else {
      lines.push('Not a URL — no analysis run.');
    }
    lines.push('');
    lines.push('Privacy note: Processing performed locally in your browser.');
    return lines.join('\n');
  }

  // --- UI events ---
  els.btnStart.addEventListener('click', startCamera);
  els.btnStop.addEventListener('click', stopCamera);
  els.fileInput.addEventListener('change', e => decodeFromFile(e.target.files[0]));
  els.btnReset.addEventListener('click', () => {
    els.resultCard.classList.add('hidden');
    els.decoded.textContent = '';
    els.reasons.innerHTML = '';
    els.score.textContent = '—';
    setBadge('—','');
  });
  els.btnCopy.addEventListener('click', async () => {
    try{ await navigator.clipboard.writeText(lastAnalysisText); alert('Analysis copied to clipboard.'); }
    catch{ alert('Copy failed.'); }
  });
  els.btnDownload.addEventListener('click', () => {
    const blob = new Blob([lastAnalysisText], {type:'text/plain'});
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'QRGuard_Plus_Report.txt';
    a.click();
    URL.revokeObjectURL(a.href);
  });

  // --- Testing aid ---
  window.QRGuardTest = async function(){
    const samples = [
      'https://example.com',
      'http://192.168.1.10/login',
      'https://bit.ly/something',
      'https://xn--pple-43d.com',
      'data:text/html;base64,PGh0bWw+'
    ];
    console.group('QRGuard+ Test');
    for (const s of samples){
      console.log('---');
      console.log('Input:', s);
      analyzeIfUrl(s);
      console.log('Badge:', els.badge.textContent, 'Score:', els.score.textContent);
      console.log('Reasons now in UI. Report:\n' + lastAnalysisText);
    }
    console.groupEnd();
  };

})();