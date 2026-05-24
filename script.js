'use strict';

// ── DOM refs ──────────────────────────────────────────────────
const scanBtn           = document.getElementById('scanBtn');
const fullScanBtnEl     = document.getElementById('fullScanBtn');
const probeBtn          = document.getElementById('probeBtn');
const stopScanBtn       = document.getElementById('stopScanBtn');
const urlInput          = document.getElementById('urlInput');
const statusTextEl      = document.getElementById('status-text');
const progressContainer = document.getElementById('progress-container');
const progressBar       = document.getElementById('progress-bar');
const progressPct       = document.getElementById('progress-percent');
const pendingCount      = document.getElementById('pending-count');
const filterSection     = document.getElementById('filter-section');
const filterInput       = document.getElementById('filterInput');
const navDot            = document.getElementById('nav-status-dot');
const results           = document.getElementById('results');
const resultsContainer  = document.getElementById('results-container');
const emptyState        = document.getElementById('empty-state');
const exportActions     = document.getElementById('actions');
const proberPanel       = document.getElementById('proberPanel');
const analyzerPanel     = document.getElementById('analyzerPanel');
const proberEmptyState  = document.getElementById('prober-empty-state');
const proberResultsArea = document.getElementById('prober-results-area');
const proberTbody       = document.getElementById('prober-tbody');
const proberActions     = document.getElementById('proberActions');
const analyzerStats     = document.getElementById('analyzerStats');
const proberStats       = document.getElementById('proberStats');
const analyzerBtns      = document.getElementById('analyzerBtns');
const proberBtns        = document.getElementById('proberBtns');

// ── Active mode ───────────────────────────────────────────────
let activeMode = 'analyzer'; // 'analyzer' | 'prober'

// ── Analyzer state ────────────────────────────────────────────
const state = {
  scanned: 0,
  endpoints:  new Set(),
  secrets:    new Set(),
  files:      new Set(),
  parameters: new Set(),
  allData:    [],
  scannedUrls: new Set(),
  isScanning: false,
  isStopped: false,
  queue: new Set(),
  totalQueued: 0,
  totalProcessed: 0,
  baseUrl: '',
};

// ── Prober state ──────────────────────────────────────────────
const proberState = {
  isRunning: false,
  isStopped: false,
  results: [],      // { path, fullUrl, status, ct }
  probed: 0,
  found: 0,
  errors: 0,
};

// ── Proxy ─────────────────────────────────────────────────────
let proxyServices = ['https://corsproxy.io/?url=', 'https://api.allorigins.win/raw?url='];

// ── Fetch helpers ─────────────────────────────────────────────
const FETCH_TIMEOUT = 12000;
const MAX_BYTES = 5 * 1024 * 1024;

async function safeFetch(url, opts = {}) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), FETCH_TIMEOUT);
  try {
    const res = await fetch(url, { signal: ctrl.signal, ...opts });
    clearTimeout(t);
    return res;
  } catch (e) { clearTimeout(t); throw e; }
}

async function fetchWithProxy(url) {
  try { new URL(url); } catch { return null; }
  for (const prefix of proxyServices) {
    try {
      const res = await safeFetch(`${prefix}${encodeURIComponent(url)}`);
      if (res.ok) {
        const cl = parseInt(res.headers.get('content-length') || '0');
        if (cl > MAX_BYTES) return null;
        return res;
      }
    } catch {}
  }
  try { const r = await safeFetch(url); return r.ok ? r : null; } catch { return null; }
}

// For prober — we need raw status, not just .ok
async function fetchStatusOnly(url) {
  try { new URL(url); } catch { return null; }
  for (const prefix of proxyServices) {
    try {
      const res = await safeFetch(`${prefix}${encodeURIComponent(url)}`);
      return { status: res.status, ct: (res.headers.get('content-type') || '').split(';')[0].trim() };
    } catch {}
  }
  try {
    const res = await safeFetch(url, { method: 'HEAD' });
    return { status: res.status, ct: (res.headers.get('content-type') || '').split(';')[0].trim() };
  } catch { return null; }
}

// ── URL helpers ───────────────────────────────────────────────
function normalizeUrl(url) {
  try {
    const u = new URL(url);
    if (!['http:', 'https:'].includes(u.protocol)) throw new Error('bad proto');
    return u.origin + u.pathname + u.search;
  } catch { throw new Error('Invalid URL: ' + url); }
}

function directoryfyUrl(url) {
  if (url.endsWith('/')) return url;
  try {
    const u = new URL(url);
    if (!u.pathname.split('/').pop().includes('.')) return url + '/';
  } catch {}
  return url;
}

function safeResolveUrl(val, base) {
  try {
    const u = new URL(val, base);
    return ['http:', 'https:'].includes(u.protocol) ? u.href : null;
  } catch { return null; }
}

// ── Patterns ──────────────────────────────────────────────────
const ENDPOINT_REGEX = /["']((?:(?:https?|wss?|ftp):\/\/)[^"'\s<>]{4,}|(?:\/[\w\-./%+?#=&:@!$'()*,;]*)(?:\?[^"'\s<>]*)?)["']/g;

const secretPatterns = {
  'AWS Access Key':         /AKIA[0-9A-Z]{16}/g,
  'AWS Secret Key':         /(?:aws[_\-.]?secret|aws[_\-.]?access)[_\-.]?key\s*[=:]\s*["']?([A-Za-z0-9/+]{40})["']?/gi,
  'Google API Key':         /AIza[0-9A-Za-z\-_]{35}/g,
  'Google OAuth2 Token':    /\bya29\.[a-z0-9_\-]{30,}\b/gi,
  'Stripe Live Key':        /sk_live_[0-9a-zA-Z]{24,}/g,
  'Stripe Test Key':        /sk_test_[0-9a-zA-Z]{24,}/g,
  'Stripe Webhook Secret':  /whsec_[0-9a-zA-Z]{32,}/g,
  'GitHub PAT':             /ghp_[0-9a-zA-Z]{36}/g,
  'GitHub App Token':       /ghs_[0-9a-zA-Z]{36}/g,
  'GitHub OAuth Token':     /gho_[0-9a-zA-Z]{36}/g,
  'GitHub Fine-Grained PAT':/github_pat_[0-9a-zA-Z_]{82}/g,
  'GitLab PAT':             /glpat-[0-9a-zA-Z\-_]{20}/g,
  'Slack Token':            /xox[baprs]-[0-9a-zA-Z\-]{10,48}/g,
  'Slack Webhook':          /https:\/\/hooks\.slack\.com\/services\/[A-Z0-9]+\/[A-Z0-9]+\/[A-Za-z0-9]+/g,
  'JWT':                    /eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]+/g,
  'Private Key':            /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY(?:\s+BLOCK)?-----/g,
  'NPM Token':              /npm_[a-zA-Z0-9]{36}/g,
  'Square Access Token':    /sq0atp-[0-9A-Za-z\-_]{22}/g,
  'MongoDB URI':            /mongodb(?:\+srv)?:\/\/[^\s"'<>]{10,}/g,
  'PostgreSQL URI':         /postgres(?:ql)?:\/\/[^\s"'<>]{10,}/g,
  'MySQL URI':              /mysql:\/\/[a-z0-9._%+\-]+:[^\s:@]+@[a-z0-9.\-]+/gi,
  'Redis URI':              /redis(?:s)?:\/\/[^\s"'<>]{6,}/g,
  'Digital Ocean Token':    /dop_v1_[a-f0-9]{64}/g,
  'Twilio Account SID':     /ACa[0-9a-f]{32}/g,
  'SendGrid API Key':       /SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}/g,
  'Mailgun API Key':        /key-[0-9a-zA-Z]{32}/g,
  'Azure Storage Key':      /DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{88}/g,
  'Discord Webhook':        /https:\/\/discord(?:app)?\.com\/api\/webhooks\/[0-9]+\/[A-Za-z0-9_\-]+/g,
  'Supabase Key':           /sbp_[a-z0-9]{40}/g,
  'Firebase DB URL':        /https:\/\/[a-z0-9\-]+\.firebaseio\.com/g,
  'Firebase API Key':       /(?:firebase|FIREBASE).{0,16}(?:key|apikey)\s*[=:]\s*["']([A-Za-z0-9\-_]{35,45})["']/gi,
  'Bearer Token':           /(?:bearer)\s+([A-Za-z0-9\-_]{20,}(?:\.[A-Za-z0-9\-_]+){1,3})/gi,
  'Generic API Key':        /(?:api[_\-.]?key|apikey|x-api-key)\s*[=:]\s*["']([A-Za-z0-9\-_]{20,64})["']/gi,
  'Generic Secret':         /(?:secret[_\-.]?key|client[_\-.]?secret)\s*[=:]\s*["']([A-Za-z0-9\-_!@#$]{16,})["']/gi,
  'Generic Password':       /(?:password|passwd|pwd)\s*[=:]\s*["']([^"']{8,64})["']/gi,
};

const SECRET_TRIGGER = /AKIA|AIza|ya29\.|sk_live|sk_test|whsec_|ghp_|ghs_|gho_|github_pat_|glpat-|xox[baprs]|eyJ[A-Za-z0-9_-]{10,}\.eyJ|-----BEGIN|mongodb|postgres|mysql:|redis:|dop_v1_|ACa[0-9a-f]|SG\.|key-[0-9a-zA-Z]{32}|sq0atp-|hooks\.slack\.com|discord\.com\/api\/webhooks|DefaultEndpointsProtocol|firebaseio|sbp_|npm_|bearer\s|api[_\-.]?key\s*[=:]|secret[_\-.]?key\s*[=:]|password\s*[=:]/i;

const BLOCKED_KEYWORDS = [
  'defaultNumberingSystem','defaultOutputCalendar','module.exports',
  'prototype','constructor','__proto__','DATE_MED','TIME_WITH','DATETIME_',
  'example','placeholder','your_','YOUR_','<your','INSERT_','REPLACE_WITH',
  'changeme','change_me',
];

const EXCLUDED_EXT = [
  '.woff','.woff2','.ttf','.otf','.eot',
  '.png','.jpg','.jpeg','.svg','.gif','.ico','.webp','.bmp',
  '.css','.less','.sass','.map',
  '.mp4','.webm','.mp3','.wav','.ogg',
  '.apk','.ipa','.dmg','.bin','.jar','.swf','.tmp','.old',
];

const IGNORED_DOMAINS = [
  'facebook.com','instagram.com','twitter.com','tiktok.com','linkedin.com',
  'youtube.com','vimeo.com','cdn.jsdelivr.net','cdnjs.cloudflare.com',
  'unpkg.com','bootstrapcdn.com','fonts.googleapis.com','fonts.gstatic.com',
  'gstatic.com','google.com','googleapis.com','googletagmanager.com',
  'googlesyndication.com','google-analytics.com','doubleclick.net',
  'newrelic.com','datadoghq.com','hotjar.com','sentry.io','mixpanel.com',
];

const DISALLOWED_PREFIXES = [
  'js://','markup://','aura://','java://','css://','object://','text://',
  'xml://','apex://','resource://','data:','mailto:','tel:','blob:',
  'file://','intent://','chrome-extension://','about:','chrome://',
];

// Sensitive paths for prober
const SENSITIVE_PATHS = [
  '/.well-known/security.txt','/.well-known/openid-configuration','/.well-known/jwks.json',
  '/.well-known/jwks','/.well-known/ai-plugin.json','/.well-known/nodeinfo',
  '/robots.txt','/sitemap.xml','/sitemap_index.xml','/manifest.json','/security.txt',
  '/ads.txt','/crossdomain.xml','/server-status','/health','/healthcheck','/ping','/ready',
  '/.git/config','/.git/HEAD','/.git/index','/.git/logs/HEAD',
  '/.gitignore','/.gitmodules','/.git-credentials','/.svn/entries',
  '/backup.sql','/dump.sql','/database.sql','/db.sql','/db_backup.sql',
  '/mysqldump.sql','/export.sql','/site.sql','/backup.zip','/backup.tar.gz',
  '/.env','/.env.local','/.env.production','/.env.development','/.env.staging',
  '/.env.backup','/.env.old','/.env.example','/env',
  '/config.json','/config.php','/config.yml','/config.yaml','/settings.php',
  '/settings.json','/settings.py','/local_settings.py','/web.config',
  '/wp-config.php','/database.php','/database.yml','/appsettings.json',
  '/appsettings.production.json','/secrets.yml','/credentials.json',
  '/config/database.yml','/config/secrets.yml','/config/master.key',
  '/sftp-config.json','/.vscode/sftp.json','/privatekey.pem','/server.key',
  '/cert.pem','/key.pem','/.pgpass','/.netrc','/token.txt',
  '/api_key.txt','/api-keys.txt','/auth.json','/oauth.json','/client_secret.json',
  '/firebase-adminsdk.json','/firebase-config.json',
  '/.aws/credentials','/.aws/config','/service-account-key.json',
  '/gcp-key.json','/.s3cfg','/.kube/config','/kubeconfig',
  '/.docker/config.json','/google-services.json',
  '/Dockerfile','/docker-compose.yml','/docker-compose.yaml',
  '/.travis.yml','/.gitlab-ci.yml','/.circleci/config.yml','/Jenkinsfile',
  '/azure-pipelines.yml','/terraform.tfstate','/terraform.tfvars',
  '/package.json','/package-lock.json','/yarn.lock','/composer.json',
  '/composer.lock','/requirements.txt','/go.mod','/.npmrc',
  '/error.log','/error_log','/access.log','/debug.log','/production.log',
  '/app.log','/laravel.log','/storage/logs/laravel.log',
  '/phpinfo.php','/info.php','/test.php','/version','/version.json',
  '/CHANGELOG.md','/README.md',
  '/api/swagger.json','/api/swagger.yaml','/api/docs','/api/openapi.json',
  '/swagger.json','/swagger.yaml','/swagger-ui.html','/v2/api-docs',
  '/openapi.json','/openapi.yaml','/redoc','/api-docs','/api.json',
  '/graphql','/graphiql','/playground','/api/graphql','/__graphql',
  '/graphql/console','/v1/graphql',
  '/admin','/admin/','/admin/login','/administrator','/admin.php',
  '/wp-admin/','/phpmyadmin/','/pma/','/adminer.php',
  '/cpanel','/dashboard','/portal','/console','/manage',
  '/metrics','/actuator','/actuator/health','/actuator/env',
  '/actuator/metrics','/actuator/heapdump','/actuator/logfile','/actuator/mappings',
  '/jolokia','/prometheus','/debug/pprof','/debug/vars','/_stats','/_health',
  '/oauth/token','/token','/oauth2/token','/jwks',
  '/main.js.map','/app.js.map','/bundle.js.map','/vendor.js.map','/index.js.map',
  '/.htaccess','/.htpasswd','/.bash_history','/.ssh/id_rsa','/.ssh/known_hosts',
  '/.ssh/authorized_keys','/.DS_Store',
  '/wp-json/wp/v2/users','/xmlrpc.php','/wp-login.php','/install.php',
  '/sites/default/settings.php',
  '/telescope','/horizon/dashboard','/__webpack_hmr','/_profiler',
  '/uploads/','/storage/','/backup/','/backups/','/tmp/','/temp/',
];

// ── UI helpers ────────────────────────────────────────────────
function setStatus(text) {
  if (statusTextEl) statusTextEl.textContent = text;
}

function setProgress(pct = null) {
  let p;
  if (pct !== null) {
    p = Math.min(100, Math.max(0, Math.round(pct)));
  } else {
    const total = state.totalQueued || 1;
    p = Math.min(95, Math.round((state.totalProcessed / total) * 100));
  }
  progressBar.style.width = p + '%';
  progressPct.textContent = p + '%';
}

function setNavDot(mode) {
  navDot.className = 'nav-status-dot dot-' + mode;
  navDot.title = { idle: 'Idle', scanning: 'Scanning…', done: 'Complete', error: 'Error' }[mode] || '';
}

function updateAnalyzerStats() {
  document.getElementById('stat-scanned').textContent    = state.scanned;
  document.getElementById('stat-endpoints').textContent  = state.endpoints.size;
  document.getElementById('stat-secrets').textContent    = state.secrets.size;
  document.getElementById('stat-files').textContent      = state.files.size;
  document.getElementById('stat-parameters').textContent = state.parameters.size;
}

function updateProberStats() {
  document.getElementById('stat-probed').textContent = proberState.probed;
  document.getElementById('stat-found').textContent  = proberState.found;
  document.getElementById('stat-errors').textContent = proberState.errors;
  pendingCount.textContent = proberState.probed + '/' + SENSITIVE_PATHS.length;
}

function setScanningState(isScanning) {
  const isProber = activeMode === 'prober';
  if (isScanning) {
    analyzerBtns.style.display = 'none';
    proberBtns.style.display = 'none';
    stopScanBtn.style.display = 'inline-flex';
    stopScanBtn.disabled = false;
    progressContainer.style.display = 'block';
    setNavDot('scanning');
  } else {
    analyzerBtns.style.display = isProber ? 'none' : 'flex';
    proberBtns.style.display   = isProber ? 'flex' : 'none';
    stopScanBtn.style.display  = 'none';
    setNavDot('done');
  }
}

function getValidUrl() {
  let raw = urlInput.value.trim();
  if (!raw) return null;
  if (!/^https?:\/\//i.test(raw)) raw = 'https://' + raw;
  try { return normalizeUrl(raw); } catch { return null; }
}

// ── Mode switcher ─────────────────────────────────────────────
document.querySelectorAll('.mode-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    if (state.isScanning || proberState.isRunning) return; // block mid-scan
    document.querySelectorAll('.mode-btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    activeMode = btn.dataset.mode;
    applyModeUI();
  });
});

function applyModeUI() {
  const isProber = activeMode === 'prober';
  analyzerPanel.style.display  = isProber ? 'none' : 'block';
  proberPanel.style.display    = isProber ? 'block' : 'none';
  analyzerStats.style.display  = isProber ? 'none' : 'block';
  proberStats.style.display    = isProber ? 'block' : 'none';
  analyzerBtns.style.display   = isProber ? 'none' : 'flex';
  proberBtns.style.display     = isProber ? 'flex' : 'none';
  exportActions.style.display  = 'none';
  proberActions.style.display  = 'none';
}

// ── Mode: PROBER ──────────────────────────────────────────────
probeBtn.addEventListener('click', startProber);

async function startProber() {
  const siteUrl = getValidUrl();
  if (!siteUrl) { alert('Enter a valid URL.'); return; }

  let origin;
  try { origin = new URL(siteUrl).origin; } catch { alert('Invalid URL.'); return; }

  // Reset state
  Object.assign(proberState, { isRunning: true, isStopped: false, results: [], probed: 0, found: 0, errors: 0 });
  proberTbody.innerHTML = '';
  proberEmptyState.style.display = 'none';
  proberResultsArea.style.display = 'block';
  proberActions.style.display = 'none';
  updateProberStats();
  setScanningState(true);
  setProgress(0);
  setStatus('Starting path probe…');

  const total = SENSITIVE_PATHS.length;

  for (let i = 0; i < total; i++) {
    if (proberState.isStopped) break;
    const path = SENSITIVE_PATHS[i];
    const fullUrl = origin + path;
    proberState.probed++;
    setProgress((i / total) * 100);
    setStatus('Probing ' + proberState.probed + '/' + total + ' — ' + path);
    if (proberState.probed % 5 === 0) await tick();

    try {
      const result = await fetchStatusOnly(fullUrl);
      if (result) {
        const { status, ct } = result;
        proberState.found++;
        const entry = { path, fullUrl, status, ct };
        proberState.results.push(entry);
        appendProberRow(entry);
      } else {
        proberState.errors++;
      }
    } catch {
      proberState.errors++;
    }
    updateProberStats();
  }

  setProgress(100);
  setStatus(proberState.isStopped
    ? 'Probe stopped — ' + proberState.found + ' paths found.'
    : 'Probe complete — ' + proberState.found + ' paths found out of ' + proberState.probed + ' checked.');
  proberState.isRunning = false;
  setScanningState(false);
  if (proberState.results.length > 0) proberActions.style.display = 'block';
}

function tick() { return new Promise(r => setTimeout(r, 0)); }

function statusClass(code) {
  if (code >= 200 && code < 300) return 'status-2xx';
  if (code >= 300 && code < 400) return 'status-3xx';
  if (code === 401 || code === 403) return 'status-403';
  if (code >= 400 && code < 500) return 'status-4xx';
  if (code >= 500) return 'status-5xx';
  return 'status-other';
}

function appendProberRow(entry) {
  const activeFilter = document.getElementById('proberFilterInput').value.toLowerCase();
  const activePill   = document.querySelector('.prober-status-pills .pill.active')?.dataset.status || 'all';
  const rangeOk = activePill === 'all' || entry.status.toString().startsWith(activePill[0]);
  const textOk  = !activeFilter || entry.path.toLowerCase().includes(activeFilter) || entry.fullUrl.toLowerCase().includes(activeFilter);
  if (!rangeOk || !textOk) return;
  proberTbody.appendChild(buildProberRow(entry));
}

// row builder
function buildProberRow(entry) {
  const tr = document.createElement('tr');
  tr.dataset.status = entry.status;
  tr.dataset.path   = entry.path.toLowerCase();
  tr.dataset.full   = entry.fullUrl.toLowerCase();

  // Status badge
  const tdSt = document.createElement('td');
  tdSt.className = 'col-status';
  const badge = document.createElement('span');
  badge.className = 'status-badge ' + statusClass(entry.status);
  badge.textContent = entry.status;
  tdSt.appendChild(badge);

  // Path
  const tdPath = document.createElement('td');
  tdPath.className = 'col-path path-cell';
  tdPath.textContent = entry.path;

  // Full URL
  const tdUrl = document.createElement('td');
  tdUrl.className = 'col-url';
  const urlSpan = document.createElement('span');
  urlSpan.className = 'probe-url-text';
  urlSpan.textContent = entry.fullUrl;
  tdUrl.appendChild(urlSpan);

  // Content-Type
  const tdCt = document.createElement('td');
  tdCt.className = 'col-ct ct-text';
  tdCt.textContent = entry.ct || '—';

  // Open button
  const tdAct = document.createElement('td');
  tdAct.className = 'col-action';
  const link = document.createElement('a');
  link.href = entry.fullUrl;
  link.target = '_blank';
  link.rel = 'noopener noreferrer';
  link.className = 'open-btn';
  link.title = 'Open in new tab';
  link.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 13v6a2 2 0 01-2 2H5a2 2 0 01-2-2V8a2 2 0 012-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/></svg>';
  tdAct.appendChild(link);

  tr.appendChild(tdSt);
  tr.appendChild(tdPath);
  tr.appendChild(tdUrl);
  tr.appendChild(tdCt);
  tr.appendChild(tdAct);
  return tr;
}

// Prober filter + pill filter
document.getElementById('proberFilterInput').addEventListener('input', e => {
  const f = e.target.value.toLowerCase();
  const pill = document.querySelector('.prober-status-pills .pill.active')?.dataset.status || 'all';
  filterProberRows(f, pill);
});

document.querySelectorAll('.prober-status-pills .pill').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.prober-status-pills .pill').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    const f = document.getElementById('proberFilterInput').value.toLowerCase();
    filterProberRows(f, btn.dataset.status);
  });
});

function filterProberRows(text, statusRange) {
  proberTbody.querySelectorAll('tr').forEach(tr => {
    const statusOk = statusRange === 'all' || tr.dataset.status.startsWith(statusRange[0]);
    const textOk = !text || tr.dataset.path.includes(text) || tr.dataset.full.includes(text);
    tr.style.display = (statusOk && textOk) ? '' : 'none';
  });
}

// ── Mode: ANALYZER ────────────────────────────────────────────
const renderedCards = new Map();

function typeMatchesTab(type, tab) {
  return { endpoints: 'endpoint', parameters: 'parameter', secrets: 'secret', files: 'file' }[tab] === type;
}

function addResult(source, type, value, line = 0) {
  if (state.allData.some(d => d.source === source && d.value === value && d.type === type)) return;
  state.allData.push({ source, type, value, line });
  if (type === 'endpoint')  state.endpoints.add(value);
  if (type === 'secret')    state.secrets.add(value);
  if (type === 'file')      state.files.add(value);
  if (type === 'parameter') state.parameters.add(value);
  updateAnalyzerStats();
  liveInjectItem(source, type, value, line);
}

function liveInjectItem(source, type, value, line) {
  const activeTab = document.querySelector('.tab-btn.active')?.dataset?.tab || 'all';
  const filt = filterInput.value.toLowerCase();
  if (activeTab !== 'all' && !typeMatchesTab(type, activeTab)) return;
  if (filt && !value.toLowerCase().includes(filt)) return;

  emptyState.style.display = 'none';
  resultsContainer.style.display = 'block';

  let cardOl = renderedCards.get(source);
  if (!cardOl) {
    const card = document.createElement('div');
    card.className = 'card';
    card.dataset.source = source;

    const header = document.createElement('div');
    header.className = 'card-source-header';

    const lbl = document.createElement('span');
    lbl.className = 'card-source-label';
    lbl.textContent = '// source';

    const srcA = document.createElement('a');
    srcA.className = 'card-source-url';
    srcA.textContent = source;
    srcA.href = source;
    srcA.target = '_blank';
    srcA.rel = 'noopener noreferrer';

    header.appendChild(lbl);
    header.appendChild(srcA);
    card.appendChild(header);
    cardOl = document.createElement('ol');
    card.appendChild(cardOl);
    results.appendChild(card);
    renderedCards.set(source, cardOl);
  }
  cardOl.appendChild(buildItem({ source, type, value, line }));
}

function buildItem(item) {
  const li = document.createElement('li');
  li.dataset.type  = item.type;
  li.dataset.value = item.value.toLowerCase();

  const lineSpan = document.createElement('span');
  lineSpan.className = 'line-number';
  lineSpan.textContent = 'L' + item.line;

  const typeBadge = document.createElement('span');
  typeBadge.className = 'type-badge type-' + item.type;
  typeBadge.textContent = item.type;

  const valSpan = document.createElement('span');
  valSpan.className = 'endpoint-text' + (item.type === 'secret' ? ' secret-item' : '');
  valSpan.textContent = item.value;

  // Clickable if it resolves to a URL
  const resolved = resolveClickable(item.value, state.baseUrl);
  if (resolved) {
    valSpan.classList.add('clickable-result');
    valSpan.title = 'Open: ' + resolved;
    valSpan.addEventListener('click', e => {
      e.stopPropagation();
      window.open(resolved, '_blank', 'noopener,noreferrer');
    });
  }

  const copyBtn = document.createElement('button');
  copyBtn.className = 'copy-btn';
  copyBtn.title = 'Copy';
  copyBtn.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1"/></svg>';
  copyBtn.addEventListener('click', e => { e.stopPropagation(); copyToClipboard(item.value, copyBtn); });

  li.appendChild(lineSpan);
  li.appendChild(typeBadge);
  li.appendChild(valSpan);
  li.appendChild(copyBtn);
  return li;
}

function resolveClickable(value, base) {
  if (!value) return null;
  if (/^[A-Za-z ]+:\s/.test(value)) return null; // secret label
  try {
    const u = new URL(value);
    if (['http:', 'https:'].includes(u.protocol)) return u.href;
  } catch {}
  if (value.startsWith('/') && base) return safeResolveUrl(value, base);
  return null;
}

function renderResults(filter = '', category = 'all') {
  results.innerHTML = '';
  renderedCards.clear();

  const filtered = state.allData.filter(item => {
    const tabOk  = category === 'all' || typeMatchesTab(item.type, category);
    const textOk = !filter || item.value.toLowerCase().includes(filter.toLowerCase()) || item.source.toLowerCase().includes(filter.toLowerCase());
    return tabOk && textOk;
  });

  if (filtered.length === 0) {
    results.innerHTML = "<div class='no-results'>No results match your filter.</div>";
    return;
  }

  const grouped = {};
  filtered.forEach(item => { (grouped[item.source] = grouped[item.source] || []).push(item); });

  for (const [source, items] of Object.entries(grouped)) {
    const card = document.createElement('div');
    card.className = 'card';
    card.dataset.source = source;

    const header = document.createElement('div');
    header.className = 'card-source-header';
    const lbl = document.createElement('span');
    lbl.className = 'card-source-label';
    lbl.textContent = '// source';
    const srcA = document.createElement('a');
    srcA.className = 'card-source-url';
    srcA.textContent = source;
    srcA.href = source;
    srcA.target = '_blank';
    srcA.rel = 'noopener noreferrer';
    header.appendChild(lbl);
    header.appendChild(srcA);
    card.appendChild(header);

    const ol = document.createElement('ol');
    items.forEach(item => ol.appendChild(buildItem(item)));
    card.appendChild(ol);
    results.appendChild(card);
    renderedCards.set(source, ol);
  }
}

async function startScan(maxDepth) {
  const siteUrl = getValidUrl();
  if (!siteUrl) { alert('Enter a valid URL.'); return; }

  Object.assign(state, {
    scanned: 0, allData: [], isScanning: true, isStopped: false,
    totalQueued: 1, totalProcessed: 0, baseUrl: siteUrl,
  });
  state.endpoints.clear(); state.secrets.clear();
  state.files.clear(); state.parameters.clear();
  state.scannedUrls.clear(); state.queue.clear();
  renderedCards.clear();

  updateAnalyzerStats();
  results.innerHTML = '';
  emptyState.style.display = 'flex';
  resultsContainer.style.display = 'none';
  filterSection.style.display = 'none';
  exportActions.style.display = 'none';
  setScanningState(true);
  setProgress(5);
  setStatus(maxDepth === 0 ? 'Scanning page…' : 'Starting recursive scan…');

  try {
    state.queue.add(siteUrl);
    await recursiveScan(siteUrl, maxDepth);
    setStatus(state.isStopped ? 'Stopped. ' + state.allData.length + ' findings.' : 'Done — ' + state.allData.length + ' findings across ' + state.scanned + ' pages.');
    setProgress(100);
    filterSection.style.display = 'flex';
    exportActions.style.display = 'block';
    renderResults();
    if (state.allData.length > 0) {
      emptyState.style.display = 'none';
      resultsContainer.style.display = 'block';
    }
  } catch (e) {
    console.error(e);
    setStatus('Scan error — check console.');
    setNavDot('error');
  }

  state.isScanning = false;
  setScanningState(false);
}

async function recursiveScan(url, maxDepth, depth = 0, targetHost = null) {
  if (state.isStopped) return;
  let normUrl;
  try { normUrl = normalizeUrl(url); } catch { return; }

  try {
    const u = new URL(normUrl);
    if (!targetHost) targetHost = u.hostname;
    const host = u.hostname;
    if (host !== targetHost && !host.endsWith('.' + targetHost)) return;
    if (depth > maxDepth || state.scannedUrls.has(normUrl)) return;

    state.queue.delete(normUrl);
    state.scannedUrls.add(normUrl);
    state.scanned++;
    state.totalProcessed++;
    updateAnalyzerStats();
    setStatus('Scanning (' + state.scanned + ') — ' + normUrl.slice(0, 70));
    setProgress();

    const res = await fetchWithProxy(normUrl);
    if (!res) return;
    const content = await res.text();

    extractEndpointsWithLines(content).forEach(e => {
      addResult(normUrl, 'endpoint', e.value, e.line);
      if (isInterestingFile(e.value)) addResult(normUrl, 'file', e.value, e.line);
      if (e.value.includes('?'))      addResult(normUrl, 'parameter', e.value, e.line);
    });
    extractSecretsWithLines(content).forEach(s => addResult(normUrl, 'secret', s.value, s.line));
    extractFilesWithLines(content).forEach(f   => addResult(normUrl, 'file', f.value, f.line));

    for (const script of extractScriptUrls(content, normUrl)) {
      if (state.isStopped) break;
      let sn; try { sn = normalizeUrl(script); } catch { continue; }
      if (!state.scannedUrls.has(sn) && !state.queue.has(sn)) { state.queue.add(sn); state.totalQueued++; }
      await recursiveScan(sn, maxDepth, depth, targetHost);
      setProgress();
    }

    if (depth < maxDepth) {
      for (const link of extractInternalLinks(content, normUrl)) {
        if (state.isStopped) break;
        let ln; try { ln = normalizeUrl(link); } catch { continue; }
        if (!state.scannedUrls.has(ln) && !state.queue.has(ln)) { state.queue.add(ln); state.totalQueued++; }
        await recursiveScan(ln, maxDepth, depth + 1, targetHost);
        setProgress();
      }
    }
  } catch (e) { console.warn('scan error:', e?.message); }
}

// ── Extractors ────────────────────────────────────────────────
function getLine(content, idx) {
  let line = 1, pos = 0;
  while ((pos = content.indexOf('\n', pos)) !== -1 && pos < idx) { line++; pos++; }
  return line;
}

function filterUrl(url) {
  const low = (url || '').toLowerCase().trim();
  return low.length >= 3 && low.length < 300 &&
    !EXCLUDED_EXT.some(e => low.endsWith(e)) &&
    !IGNORED_DOMAINS.some(d => low.includes(d)) &&
    !DISALLOWED_PREFIXES.some(p => low.startsWith(p)) &&
    !low.includes('base64') && !low.includes('__webpack');
}

function isInterestingFile(url) {
  if (!url) return false;
  const c = url.split('?')[0].toLowerCase();
  return ['.json','.xml','.config','.env','.yaml','.yml','.sql','.db','.bak',
          '.zip','.tar','.gz','.7z','.pdf','.doc','.docx','.js','.html',
          '.php','.asp','.aspx','.jsp','.txt','.pem','.key','.crt'].some(e => c.endsWith(e));
}

function extractEndpointsWithLines(content) {
  const found = []; let m;
  const re = new RegExp(ENDPOINT_REGEX.source, ENDPOINT_REGEX.flags);
  while ((m = re.exec(content)) !== null) {
    const value = m[1];
    if (value && filterUrl(value)) found.push({ value, line: getLine(content, m.index) });
  }
  return found;
}

function extractSecretsWithLines(content) {
  if (!SECRET_TRIGGER.test(content)) return [];
  const found = [];
  for (const [name, rx] of Object.entries(secretPatterns)) {
    let re; try { re = new RegExp(rx.source, rx.flags.includes('g') ? rx.flags : rx.flags + 'g'); } catch { continue; }
    let m;
    while ((m = re.exec(content)) !== null) {
      const val = (m[1] || m[0]).trim();
      if (val.length < 8 || val.length > 800) continue;
      if (BLOCKED_KEYWORDS.some(k => val.toLowerCase().includes(k.toLowerCase()))) continue;
      found.push({ value: name + ': ' + val, line: getLine(content, m.index) });
    }
  }
  return found;
}

function extractFilesWithLines(content) {
  const re = /["']([^"'\s<>]*\.(?:json|xml|config|env|yaml|yml|sql|db|bak|zip|tar|gz|7z|pdf|doc|docx|js|html|php|asp|aspx|jsp|txt|pem|key|crt)(?:\?[^"'\s]*)?)["']/gi;
  const found = []; let m;
  while ((m = re.exec(content)) !== null) {
    const v = m[1];
    if (v && !v.startsWith('.') && v.length >= 4 && v.length <= 250) found.push({ value: v, line: getLine(content, m.index) });
  }
  return found;
}

function extractInternalLinks(html, baseUrl) {
  const base = directoryfyUrl(baseUrl);
  const targetHost = new URL(base).hostname.replace(/^www\./, '');
  const re = /href=["']([^"']{1,300})["']/gi;
  const links = []; let m;
  while ((m = re.exec(html)) !== null) {
    try {
      const u = new URL(m[1], base);
      if (!['http:', 'https:'].includes(u.protocol)) continue;
      const h = u.hostname.replace(/^www\./, '');
      if ((h === targetHost || u.hostname.endsWith('.' + targetHost)) &&
          !u.pathname.endsWith('.js') && !u.pathname.endsWith('.css')) {
        try { links.push(normalizeUrl(u.href.split('#')[0])); } catch {}
      }
    } catch {}
  }
  return [...new Set(links)];
}

function extractScriptUrls(html, baseUrl) {
  const base = directoryfyUrl(baseUrl);
  const targetHost = new URL(base).hostname.replace(/^www\./, '');
  const re = /<script[^>]+src=["']([^"']{1,300})["']/gi;
  const scripts = []; let m;
  while ((m = re.exec(html)) !== null) {
    try {
      const u = new URL(m[1], base);
      if (!['http:', 'https:'].includes(u.protocol)) continue;
      const h = u.hostname.replace(/^www\./, '');
      if (h === targetHost || u.hostname.endsWith('.' + targetHost)) {
        try { scripts.push(normalizeUrl(u.href)); } catch {}
      }
    } catch {}
  }
  return [...new Set(scripts)];
}

// ── Stop button ───────────────────────────────────────────────
stopScanBtn.addEventListener('click', () => {
  state.isStopped = true;
  proberState.isStopped = true;
  stopScanBtn.disabled = true;
  setStatus('Stopping…');
});

// ── Scan buttons ──────────────────────────────────────────────
scanBtn.addEventListener('click', () => { if (!state.isScanning) startScan(0); });
fullScanBtnEl.addEventListener('click', () => { if (!state.isScanning) startScan(3); });
urlInput.addEventListener('keydown', e => {
  if (e.key === 'Enter' && !state.isScanning && !proberState.isRunning) {
    if (activeMode === 'analyzer') startScan(0);
    else startProber();
  }
});

// ── Proxy select ──────────────────────────────────────────────
document.getElementById('proxySelect').addEventListener('change', e => {
  const v = e.target.value;
  if (v === 'corsproxy')   proxyServices = ['https://corsproxy.io/?url='];
  else if (v === 'allorigins') proxyServices = ['https://api.allorigins.win/raw?url='];
  else proxyServices = [];
});

// ── Tabs ──────────────────────────────────────────────────────
document.querySelectorAll('.tab-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelector('.tab-btn.active')?.classList.remove('active');
    btn.classList.add('active');
    renderResults(filterInput.value, btn.dataset.tab);
  });
});

filterInput.addEventListener('input', e => {
  const f = e.target.value.toLowerCase();
  const tab = document.querySelector('.tab-btn.active')?.dataset.tab || 'all';
  results.querySelectorAll('.card').forEach(card => {
    const src = card.dataset.source || '';
    let vis = 0;
    card.querySelectorAll('li').forEach(li => {
      const t  = li.dataset.type  || '';
      const v  = li.dataset.value || '';
      const ok = (tab === 'all' || typeMatchesTab(t, tab)) && (!f || v.includes(f) || src.toLowerCase().includes(f));
      li.style.display = ok ? '' : 'none';
      if (ok) vis++;
    });
    card.style.display = vis > 0 ? '' : 'none';
  });
});

// ── Clipboard ─────────────────────────────────────────────────
async function copyToClipboard(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
    btn.classList.add('copied');
    btn.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="20 6 9 17 4 12"/></svg>';
    setTimeout(() => {
      btn.classList.remove('copied');
      btn.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1"/></svg>';
    }, 2000);
  } catch {}
}

// ── Exports: Analyzer ─────────────────────────────────────────
// .txt — one URL per line (values only, no labels)
document.getElementById('exportTxt').addEventListener('click', () => {
  const lines = state.allData.map(d => d.value);
  downloadFile('results.txt', lines.join('\n'), 'text/plain');
});

// .json — array of { type, value, source, line }
document.getElementById('exportJson').addEventListener('click', () => {
  const out = state.allData.map(d => ({ type: d.type, value: d.value, source: d.source, line: d.line }));
  downloadFile('results.json', JSON.stringify(out, null, 2), 'application/json');
});

// .csv — type, value, source
document.getElementById('exportCsv').addEventListener('click', () => {
  const rows = ['type,value,source'];
  state.allData.forEach(d => {
    const esc = v => '"' + String(v).replace(/"/g, '""') + '"';
    rows.push([esc(d.type), esc(d.value), esc(d.source)].join(','));
  });
  downloadFile('results.csv', rows.join('\n'), 'text/csv');
});

// .md — grouped by type, one URL per line
document.getElementById('exportMd').addEventListener('click', () => {
  const groups = {};
  state.allData.forEach(d => { (groups[d.type] = groups[d.type] || []).push(d.value); });
  let md = '# Scan Results\n\n**Target:** ' + state.baseUrl + '\n\n';
  for (const [type, values] of Object.entries(groups)) {
    md += '## ' + type.charAt(0).toUpperCase() + type.slice(1) + 's\n\n';
    values.forEach(v => { md += '- `' + v + '`\n'; });
    md += '\n';
  }
  downloadFile('results.md', md, 'text/markdown');
});

// ── Exports: Prober ───────────────────────────────────────────
document.getElementById('exportProberTxt').addEventListener('click', () => {
  const lines = proberState.results.map(r => r.status + '  ' + r.fullUrl);
  downloadFile('paths.txt', lines.join('\n'), 'text/plain');
});

document.getElementById('exportProberJson').addEventListener('click', () => {
  const out = proberState.results.map(r => ({ status: r.status, path: r.path, url: r.fullUrl, contentType: r.ct }));
  downloadFile('paths.json', JSON.stringify(out, null, 2), 'application/json');
});

function downloadFile(name, content, type) {
  const blob = new Blob([content], { type });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = name;
  document.body.appendChild(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 100);
}
