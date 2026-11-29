// Run with: ~/.bun/bin/bun server.js
import { createPublicKey, verify as cryptoVerify, X509Certificate } from 'crypto';
import { Database } from 'bun:sqlite';
import { unlink, rename } from 'node:fs/promises';
const htmlPath = new URL('./index.html', import.meta.url);

// ── Malware cache (SQLite) ────────────────────────────────────────────────────
const DB_PATH = process.env.MALWARE_DB_PATH || './malware.db';
const db = new Database(DB_PATH);
db.exec('PRAGMA journal_mode = WAL');
db.exec(`
  CREATE TABLE IF NOT EXISTS malware (
    package_name TEXT NOT NULL,
    version     TEXT,
    scope       TEXT,
    malid       TEXT,
    source      TEXT,
    blocked_at  TEXT NOT NULL,
    ecosystem   TEXT NOT NULL,
    reason_json TEXT,
    description TEXT,
    PRIMARY KEY (ecosystem, package_name, version, malid, blocked_at)
  );
  CREATE INDEX IF NOT EXISTS idx_malware_blocked_at ON malware(blocked_at DESC);
  CREATE INDEX IF NOT EXISTS idx_malware_package    ON malware(package_name);
  CREATE TABLE IF NOT EXISTS sync_meta (
    key TEXT PRIMARY KEY,
    value TEXT
  );
  CREATE TABLE IF NOT EXISTS sync_windows (
    ecosystem    TEXT NOT NULL,
    window_start TEXT NOT NULL,
    window_end   TEXT NOT NULL,
    synced_at    TEXT NOT NULL,
    PRIMARY KEY (ecosystem, window_start)
  );
`);

// Chainguard Libraries VEX (OpenVEX) — backported-fix statements, one row per
// (package build version, vulnerability). Refreshed daily alongside the malware
// mirror; a cold lookup falls back to a live per-package fetch.
db.exec(`
  CREATE TABLE IF NOT EXISTS vex (
    ecosystem    TEXT NOT NULL,   -- 'pypi' | 'maven'
    package_name TEXT NOT NULL,   -- pypi: normalized name; maven: group/artifact
    base_version TEXT NOT NULL,   -- upstream version (cgr build suffix stripped)
    full_version TEXT NOT NULL,   -- chainguard build version (from the purl)
    vuln_name    TEXT,            -- advisory id (CGA-…)
    cve          TEXT,
    ghsa         TEXT,
    aliases_json TEXT,
    fixed_at     TEXT,            -- statement timestamp (when the fix was published)
    synced_at    TEXT NOT NULL,
    PRIMARY KEY (ecosystem, package_name, full_version, vuln_name)
  );
  CREATE INDEX IF NOT EXISTS idx_vex_pkg ON vex(ecosystem, package_name);
`);
// Migration: add fixed_at column if this DB predates it, then ensure its index.
if (!db.prepare(`SELECT 1 FROM pragma_table_info('vex') WHERE name='fixed_at'`).get()) {
  db.exec(`ALTER TABLE vex ADD COLUMN fixed_at TEXT`);
}
db.exec(`CREATE INDEX IF NOT EXISTS idx_vex_fixed_at ON vex(fixed_at)`);

// Severity per vulnerability, enriched from OSV. Keyed on the vulnerability
// rather than the vex row: severity is a property of the CVE, and the ~15k vex
// rows only carry ~170 distinct ids. Keeping it in its own table also means it
// survives runVexSync()'s `DELETE FROM vex` without a save-and-restore pass.
db.exec(`
  CREATE TABLE IF NOT EXISTS cve_severity (
    vuln_id     TEXT PRIMARY KEY,  -- CVE id, or GHSA when the statement has no CVE
    severity    TEXT,              -- CRITICAL|HIGH|MEDIUM|LOW|NEGLIGIBLE|UNKNOWN, or NOT_FOUND/ERROR
    cvss_score  REAL,              -- computed CVSS v3.1 base score; null for v4-only vectors
    cvss_vector TEXT,
    source      TEXT,              -- 'ghsa' | 'cve'
    fetched_at  TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_cve_severity_sev ON cve_severity(severity);
`);

// GHSA bands use MODERATE where we (and CVSS) say MEDIUM.
const SEVERITY_BANDS = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'NEGLIGIBLE', 'UNKNOWN'];
function normSeverityBand(band) {
  const b = String(band || '').toUpperCase();
  if (b === 'MODERATE') return 'MEDIUM';
  return SEVERITY_BANDS.includes(b) ? b : 'UNKNOWN';
}
// True only for a band a caller actually named, so an absent `sev` query param is
// distinguishable from an unrecognized one (which normSeverityBand maps to UNKNOWN).
function isSeverityBand(raw) {
  const b = String(raw || '').toUpperCase();
  return b === 'MODERATE' || SEVERITY_BANDS.includes(b);
}

// Shared SQL for reading a vex row's band. Severity is keyed on the vulnerability,
// so it's constant across every row of a (package × vulnerability) group — but
// SQLite still wants the aggregate form inside a GROUP BY select. Sentinels and
// ids the enrichment pass hasn't reached collapse to UNKNOWN, so a band filter
// never hides rows.
const VEX_SEV_JOIN = `LEFT JOIN cve_severity s ON s.vuln_id = COALESCE(NULLIF(vex.cve, ''), vex.ghsa)`;
const VEX_SEV_IN = SEVERITY_BANDS.map(b => `'${b}'`).join(',');
const VEX_SEV_ROW = `CASE WHEN s.severity IN (${VEX_SEV_IN}) THEN s.severity ELSE 'UNKNOWN' END`;
const VEX_SEV_AGG = `CASE WHEN MAX(s.severity) IN (${VEX_SEV_IN}) THEN MAX(s.severity) ELSE 'UNKNOWN' END`;

// Migration: add published_at column if not present
{
  const hasPubCol = db.prepare(`SELECT 1 FROM pragma_table_info('malware') WHERE name='published_at'`).get();
  if (!hasPubCol) {
    db.exec(`
      ALTER TABLE malware ADD COLUMN published_at TEXT;
      CREATE INDEX IF NOT EXISTS idx_malware_published ON malware(published_at);
    `);
  }
}

// Ensure compound indexes for common TDD query patterns
db.exec(`
  CREATE INDEX IF NOT EXISTS idx_malware_eco_pub   ON malware(ecosystem, published_at);
  CREATE INDEX IF NOT EXISTS idx_malware_src_pub   ON malware(source, published_at);
  CREATE INDEX IF NOT EXISTS idx_malware_eco_blk   ON malware(ecosystem, blocked_at DESC);
  CREATE INDEX IF NOT EXISTS idx_malware_malid     ON malware(malid);
  CREATE INDEX IF NOT EXISTS idx_malware_pkg_src   ON malware(package_name, ecosystem, source);
`);

// When OSV published each MAL advisory. The blocklist row carries the MAL id but
// not its publication date, so "did we find this before it had a MAL id?" needs
// one lookup per advisory, cached here. 'NOT_FOUND'/'ERROR' are sentinels, same
// convention as malware.published_at, so a failed lookup isn't retried forever.
db.exec(`
  CREATE TABLE IF NOT EXISTS mal_published (
    malid      TEXT PRIMARY KEY,
    published  TEXT NOT NULL,
    fetched_at TEXT NOT NULL
  );
`);

const insertMalware = db.prepare(`
  INSERT INTO malware
    (package_name, version, scope, malid, source, blocked_at, ecosystem, reason_json, description)
  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  ON CONFLICT(ecosystem, package_name, version, malid, blocked_at) DO UPDATE SET
    scope        = excluded.scope,
    source       = excluded.source,
    reason_json  = excluded.reason_json,
    description  = excluded.description
`);

// ── Malware enrichment (publish-date fetch from registries) ──────────────────
const enrichState = { running: false, done: 0, total: 0, failed: 0, error: null, startedAt: null, finishedAt: null };

async function fetchNpmTimestamps(packageName) {
  const res = await fetch(`https://registry.npmjs.org/${packageName}`);
  if (!res.ok) return null;
  const data = await res.json();
  const time = data.time || {};
  const skip = new Set(['created', 'modified', 'unpublished']);
  const out = {};
  for (const [k, v] of Object.entries(time)) {
    if (!skip.has(k)) out[k] = v;
  }
  out[''] = time.created || null; // for package-wide blocks
  return out;
}

async function fetchPypiTimestamps(packageName) {
  const res = await fetch(`https://pypi.org/pypi/${encodeURIComponent(packageName)}/json`);
  if (!res.ok) return null;
  const data = await res.json();
  const releases = data.releases || {};
  const out = {};
  for (const [ver, files] of Object.entries(releases)) {
    const uploadTime = files?.[0]?.upload_time;
    if (uploadTime) out[ver] = uploadTime.endsWith('Z') ? uploadTime : uploadTime + 'Z';
  }
  const firstDate = Object.values(out).sort()[0] || null;
  out[''] = firstDate;
  return out;
}

// Publish times come from the POM's Last-Modified on repo1 rather than the
// solrsearch API, which is rate-limited, slow enough to blow the fetch timeout,
// and lags the CDN for freshly published artifacts.
const MAVEN_BASE = 'https://repo1.maven.org/maven2';

function mavenCoords(packageName) {
  // OSV/Sentinel use group:artifact; some sources use group/artifact.
  const sepIdx = packageName.includes(':') ? packageName.indexOf(':') : packageName.indexOf('/');
  if (sepIdx < 0) return null;
  return { group: packageName.slice(0, sepIdx).replace(/\./g, '/'), artifact: packageName.slice(sepIdx + 1) };
}

async function fetchMavenPomDate(groupPath, artifact, version) {
  const res = await fetch(`${MAVEN_BASE}/${groupPath}/${artifact}/${version}/${artifact}-${version}.pom`, { method: 'HEAD' });
  const lastMod = res.ok ? res.headers.get('last-modified') : null; // 404s still carry a Last-Modified
  return lastMod ? new Date(lastMod).toISOString() : null;
}

async function fetchMavenTimestamps(packageName, versions) {
  const coords = mavenCoords(packageName);
  if (!coords) return null;
  const { group, artifact } = coords;

  const out = {};
  for (const version of versions) {
    if (!version) continue;
    const ts = await fetchMavenPomDate(group, artifact, version);
    if (ts) out[version] = ts;
  }

  // Package-wide block: date it from the oldest version Central still lists.
  if (versions.includes('')) {
    const res = await fetch(`${MAVEN_BASE}/${group}/${artifact}/maven-metadata.xml`);
    const oldest = res.ok ? (await res.text()).match(/<version>([^<]+)<\/version>/)?.[1] : null;
    if (oldest) out[''] = await fetchMavenPomDate(group, artifact, oldest);
  }
  return out;
}

// nuget.org's registration index carries a `published` timestamp per version.
// Pages are inlined for small packages and linked for large ones; malware
// packages are invariably tiny, but follow the link so the big ones still work.
async function fetchNuGetTimestamps(packageName) {
  const id = packageName.toLowerCase(); // the registration path is lowercased
  const res = await fetch(`https://api.nuget.org/v3/registration5-semver1/${encodeURIComponent(id)}/index.json`);
  if (!res.ok) return null;
  const data = await res.json();

  const out = {};
  for (const page of data.items || []) {
    let entries = page.items;
    if (!entries && page['@id']) {
      const pageRes = await fetch(page['@id']);
      entries = pageRes.ok ? (await pageRes.json()).items : null;
    }
    for (const entry of entries || []) {
      const ce = entry.catalogEntry;
      if (!ce?.version || !ce.published) continue;
      // nuget.org reports `published: 1900-01-01` for unlisted versions rather
      // than the real upload time. Treat it as unknown — keeping it would put a
      // 126-year lag into the stats.
      if (ce.published.startsWith('1900-01-01')) continue;
      out[ce.version] = new Date(ce.published).toISOString();
    }
  }
  out[''] = Object.values(out).sort()[0] || null; // package-wide block
  return out;
}

// The Go module proxy escapes uppercase letters as '!' + lowercase so that
// module paths stay unambiguous on case-insensitive filesystems.
function goEscapeModule(module) {
  return module.replace(/[A-Z]/g, c => '!' + c.toLowerCase());
}

async function fetchGoTimestamps(module, versions) {
  const escaped = goEscapeModule(module);
  const fetchInfo = async (path) => {
    const res = await fetch(`https://proxy.golang.org/${escaped}/${path}`);
    if (!res.ok) return null;
    const info = await res.json();
    return info?.Time ? new Date(info.Time).toISOString() : null;
  };

  const out = {};
  for (const version of versions) {
    if (!version) continue;
    const ts = await fetchInfo(`@v/${encodeURIComponent(version)}.info`);
    if (ts) out[version] = ts;
  }
  // Package-wide block: @v/list is empty for modules that only ever published
  // pseudo-versions, so date it from @latest (module root, not under @v/).
  if (versions.includes('')) out[''] = await fetchInfo('@latest');
  return out;
}

async function runMalwareEnrich() {
  if (enrichState.running) throw new Error('Enrichment already in progress');
  enrichState.running = true;
  enrichState.done = 0;
  enrichState.total = 0;
  enrichState.failed = 0;
  enrichState.error = null;
  enrichState.startedAt = new Date().toISOString();
  enrichState.finishedAt = null;

  try {
    const pending = db.prepare(`
      SELECT ecosystem, package_name FROM malware
      WHERE published_at IS NULL
      GROUP BY ecosystem, package_name
      ORDER BY MAX(blocked_at) DESC
    `).all();
    enrichState.total = pending.length;

    const updateStmt = db.prepare(`UPDATE malware SET published_at = ? WHERE ecosystem = ? AND package_name = ? AND version = ?`);

    const BATCH = 50;
    const FETCH_TIMEOUT = 8000;
    const withTimeout = (p) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), FETCH_TIMEOUT))]);

    for (let i = 0; i < pending.length; i += BATCH) {
      const batch = pending.slice(i, i + BATCH);
      await Promise.allSettled(batch.map(async ({ ecosystem, package_name }) => {
        const versions = db.prepare(
          `SELECT version FROM malware WHERE ecosystem = ? AND package_name = ? AND published_at IS NULL`
        ).all(ecosystem, package_name).map(r => r.version);

        try {
          let timeMap;
          if (ecosystem === 'npm')        timeMap = await withTimeout(fetchNpmTimestamps(package_name));
          else if (ecosystem === 'PyPI')  timeMap = await withTimeout(fetchPypiTimestamps(package_name));
          else if (ecosystem === 'NuGet') timeMap = await withTimeout(fetchNuGetTimestamps(package_name));
          else if (ecosystem === 'Go')    timeMap = await withTimeout(fetchGoTimestamps(package_name, versions));
          else                            timeMap = await withTimeout(fetchMavenTimestamps(package_name, versions));

          db.transaction(() => {
            for (const version of versions) {
              updateStmt.run(timeMap?.[version] ?? 'NOT_FOUND', ecosystem, package_name, version);
            }
          })();
        } catch {
          db.prepare(`UPDATE malware SET published_at = 'ERROR' WHERE ecosystem = ? AND package_name = ? AND published_at IS NULL`)
            .run(ecosystem, package_name);
          enrichState.failed++;
        }
        enrichState.done++;
      }));
      await new Promise(r => setTimeout(r, 0));
    }
  } catch (err) {
    enrichState.error = err.message;
    throw err;
  } finally {
    enrichState.running = false;
    enrichState.finishedAt = new Date().toISOString();
  }
}

// ── MAL advisory publication dates (OSV) ─────────────────────────────────────
// Only advisories that can decide a race are fetched: a MAL id matters here when
// the same package also carries a block we raised ourselves. That keeps the pass
// at a few tens of thousands of lookups instead of every MAL id in the mirror.
const malPubState = { running: false, done: 0, total: 0, failed: 0, error: null, startedAt: null, finishedAt: null };

function malPublishedPending() {
  return db.prepare(`
    SELECT DISTINCT m.malid FROM malware m
    WHERE m.malid LIKE 'MAL-%'
      AND NOT EXISTS (SELECT 1 FROM mal_published p WHERE p.malid = m.malid AND p.published <> 'ERROR')
      AND EXISTS (
        SELECT 1 FROM malware o
        WHERE o.package_name = m.package_name AND o.ecosystem = m.ecosystem AND o.source <> 'osv'
      )
  `).all().map(r => r.malid);
}

function malPublishedCounts() {
  const row = db.prepare(`
    SELECT
      COUNT(*) AS known,
      COUNT(CASE WHEN published NOT IN ('NOT_FOUND','ERROR') THEN 1 END) AS dated
    FROM mal_published
  `).get();
  return { ...row, pending: malPublishedPending().length };
}

async function runMalPublishedSync() {
  if (malPubState.running) throw new Error('MAL publication sync already in progress');
  Object.assign(malPubState, { running: true, done: 0, total: 0, failed: 0, error: null, startedAt: new Date().toISOString(), finishedAt: null });

  try {
    const pending = malPublishedPending();
    malPubState.total = pending.length;

    const upsert = db.prepare(`INSERT OR REPLACE INTO mal_published (malid, published, fetched_at) VALUES (?, ?, ?)`);
    const BATCH = 40;
    for (let i = 0; i < pending.length; i += BATCH) {
      const batch = pending.slice(i, i + BATCH);
      const results = await Promise.all(batch.map(async malid => {
        try {
          const res = await fetch(`${OSV_API_BASE}/${encodeURIComponent(malid)}`);
          if (res.status === 404) return [malid, 'NOT_FOUND'];
          if (!res.ok) throw new Error(`OSV ${res.status}`);
          const published = (await res.json())?.published;
          return [malid, published || 'NOT_FOUND'];
        } catch {
          malPubState.failed++;
          return [malid, 'ERROR'];
        }
      }));
      const now = new Date().toISOString();
      db.transaction(() => { for (const [malid, published] of results) upsert.run(malid, published, now); })();
      malPubState.done += batch.length;
      await new Promise(r => setTimeout(r, 0));
    }
  } catch (err) {
    malPubState.error = err.message;
    throw err;
  } finally {
    malPubState.running = false;
    malPubState.finishedAt = new Date().toISOString();
  }
}

// ── Platform API token (server-side storage + auto-refresh) ───────────────────

// Platform API ecosystem values and their DB names
const PLATFORM_ECOSYSTEMS = [
  { apiName: 'npm',   dbName: 'npm'   },
  { apiName: 'Maven', dbName: 'Maven' },
  { apiName: 'PyPI',  dbName: 'PyPI'  },
  { apiName: 'NuGet', dbName: 'NuGet' },
  { apiName: 'Go',    dbName: 'Go'    },
];

// One-time cleanup: earlier syncs stored rows under the API's inconsistent ecosystem
// casing (e.g. 'pypi'/'maven'), producing orphan rows the read path never queries.
// Drop anything outside the canonical set (derived here so it can't wipe a real ecosystem).
{
  const canonical = PLATFORM_ECOSYSTEMS.map(e => e.dbName);
  const res = db.prepare(`DELETE FROM malware WHERE ecosystem NOT IN (${canonical.map(() => '?').join(',')})`).run(...canonical);
  if (res.changes) console.log(`[migration] removed ${res.changes} orphan malware row(s) with non-canonical ecosystem casing`);
}

let platformToken = process.env.PLATFORM_API_TOKEN || null;
let platformTokenExpiry = null; // Unix timestamp (ms)
let tokenRefreshTimer = null;

// The malware blocklist API lives behind console-api; a token minted for any
// other audience (e.g. the libraries.cgr.dev registry) is rejected with a
// confusing HTTP 500, so we validate the aud claim up front.
const EXPECTED_TOKEN_AUDIENCE = 'https://console-api.enforce.dev';

function decodePlatformTokenPayload(token) {
  try {
    return JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString());
  } catch { return null; }
}

function parsePlatformTokenExpiry(token) {
  const payload = decodePlatformTokenPayload(token);
  return payload?.exp ? payload.exp * 1000 : null;
}

// Returns the aud claim as an array (JWT aud may be a string or array), or null.
function parsePlatformTokenAudiences(token) {
  const aud = decodePlatformTokenPayload(token)?.aud;
  if (!aud) return null;
  return Array.isArray(aud) ? aud : [aud];
}

function tokenAudienceOk(token) {
  const auds = parsePlatformTokenAudiences(token);
  // If we can't read an aud claim, don't block — let the API be the judge.
  return !auds || auds.includes(EXPECTED_TOKEN_AUDIENCE);
}

function setPlatformToken(token) {
  platformToken = token || null;
  platformTokenExpiry = token ? parsePlatformTokenExpiry(token) : null;
  if (token && !tokenAudienceOk(token)) {
    console.warn(`[platform-token] WARNING: token audience is ${JSON.stringify(parsePlatformTokenAudiences(token))}, expected ${EXPECTED_TOKEN_AUDIENCE} — malware sync will fail with HTTP 500`);
  }
  if (tokenRefreshTimer) { clearTimeout(tokenRefreshTimer); tokenRefreshTimer = null; }
  if (platformTokenExpiry) scheduleTokenRefresh();
}

let tokenRefreshInFlight = null;
// Single-flight: concurrent callers (e.g. parallel ecosystem syncs all hitting 401
// at once) share one chainctl mint instead of spawning several.
function refreshPlatformTokenViaChainctl() {
  if (tokenRefreshInFlight) return tokenRefreshInFlight;
  tokenRefreshInFlight = (async () => {
    try {
      if (ON_GCP) await ensureChainctlLogin(); // establish an ambient session first
      const proc = Bun.spawn(['chainctl', 'auth', 'token', '--audience', 'https://console-api.enforce.dev'], {
        stdout: 'pipe', stderr: 'pipe',
      });
      const text = await new Response(proc.stdout).text();
      const code = await proc.exited;
      if (code !== 0) throw new Error(`chainctl exited ${code}`);
      const token = text.trim();
      if (!token) throw new Error('empty token');
      setPlatformToken(token);
      console.log('Platform token refreshed via chainctl, expires', new Date(platformTokenExpiry).toISOString());
      return token;
    } catch (err) {
      console.error('chainctl token refresh failed:', err.message);
      return null;
    }
  })();
  tokenRefreshInFlight.finally(() => { tokenRefreshInFlight = null; });
  return tokenRefreshInFlight;
}

// Proactively refresh if the token is missing or within `minMs` of expiry — called
// before a sync so a long page-through doesn't hit a mid-flight 401 (which can
// truncate pagination). Never throws; best-effort.
async function ensurePlatformTokenFresh(minMs = 10 * 60 * 1000) {
  const needsRefresh = !platformToken || (platformTokenExpiry && platformTokenExpiry - Date.now() < minMs);
  if (needsRefresh) {
    console.log('[malware-sync] platform token missing or near expiry — refreshing before sync');
    await refreshPlatformTokenViaChainctl();
  }
}

function scheduleTokenRefresh() {
  if (!platformTokenExpiry) return;
  const refreshAt = platformTokenExpiry - 5 * 60 * 1000; // 5 min before expiry
  const delay = refreshAt - Date.now();
  // If we're already past the refresh point, don't spin — wait 60s before retrying
  tokenRefreshTimer = setTimeout(async () => {
    await refreshPlatformTokenViaChainctl();
  }, Math.max(60000, delay));
}

// (Startup platform-token seeding is relocated below, after the registry-auth
// helpers, so it can use the GCP workload-identity login path without a TDZ.)

// ── Chainguard Libraries registry auth (libraries.cgr.dev) ──────────────────
// Unlike console-api, the registry doesn't want a pre-exchanged token: it takes
// HTTP Basic where username = the assumable identity UIDP and password = the raw
// projected OIDC token (aud=issuer.enforce.dev) — the registry performs the STS
// exchange itself. This is what makes it work under K8s workload identity where
// chainctl can't mint the libraries.cgr.dev audience non-interactively.
//   Set CHAINGUARD_IDENTITY (identity UIDP) + mount the projected token at
//   SA_TOKEN_PATH. A user-supplied Basic credential from Settings still overrides,
//   and CGR_REGISTRY_TOKEN (bearer) / chainctl are kept as fallbacks for other envs.
const CHAINGUARD_IDENTITY = process.env.CHAINGUARD_IDENTITY || '';
const SA_TOKEN_PATH = process.env.SA_TOKEN_PATH || '/var/run/chainguard/oidc/oidc-token';
const REGISTRY_AUDIENCE = 'libraries.cgr.dev';
// Cloud Run (and other GCP compute) has no projected-token file; instead we pull
// a Google-signed OIDC token from the instance metadata server. Detected via
// K_SERVICE (always set by Cloud Run); override with CGR_AMBIENT=gcp elsewhere.
const ON_GCP = !!process.env.K_SERVICE || (process.env.CGR_AMBIENT || '').toLowerCase() === 'gcp';
const METADATA_ID_TOKEN_URL = 'http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity';
const WORKLOAD_OIDC_AUDIENCE = 'https://issuer.enforce.dev';
let chainctlLoginAt = 0;          // last successful ambient login (ms)
let chainctlLoginInFlight = null; // single-flight guard
let registryToken = process.env.CGR_REGISTRY_TOKEN || null;
let registryTokenExpiry = registryToken ? parsePlatformTokenExpiry(registryToken) : null;
let registryHeaderCache = { header: null, refreshAt: 0 }; // Basic(UIDP:oidc), rebuilt every 60s

async function readProjectedToken() {
  try { return (await Bun.file(SA_TOKEN_PATH).text()).trim(); }
  catch { return null; }
}

// Google-signed OIDC token for the runtime service account (Cloud Run / GCE).
// subject = the SA's numeric ID, which the assumable identity's claim_match
// validates; aud = issuer.enforce.dev (what the registry STS and chainctl want).
async function fetchGcpIdToken(audience = WORKLOAD_OIDC_AUDIENCE) {
  try {
    const res = await fetch(`${METADATA_ID_TOKEN_URL}?audience=${encodeURIComponent(audience)}&format=full`,
      { headers: { 'Metadata-Flavor': 'Google' }, signal: AbortSignal.timeout(2000) });
    if (!res.ok) throw new Error(`metadata HTTP ${res.status}`);
    return (await res.text()).trim();
  } catch (err) {
    console.warn('[cgr] GCP metadata token fetch failed:', err.message);
    return null;
  }
}

// The OIDC token used as the registry Basic password: the K8s projected token in
// the lab, else the GCP metadata token on Cloud Run. The registry does the STS
// exchange itself, so no chainctl needed for registry reads.
async function getWorkloadOidcToken() {
  const projected = await readProjectedToken();
  if (projected) return projected;
  if (ON_GCP) return await fetchGcpIdToken();
  return null;
}

// console-api needs a *Chainguard* bearer token (an STS exchange), which chainctl
// (bundled in the image) performs given the GCP metadata token + identity UIDP.
// We log in once and re-login well before the ~1h expiry; afterwards the existing
// `chainctl auth token` calls succeed. No-op off GCP (the lab uses the file path).
async function ensureChainctlLogin() {
  if (!ON_GCP || !CHAINGUARD_IDENTITY) return false;
  if (Date.now() - chainctlLoginAt < 45 * 60 * 1000) return true;
  if (chainctlLoginInFlight) return chainctlLoginInFlight;
  chainctlLoginInFlight = (async () => {
    const token = await fetchGcpIdToken();
    if (!token) return false;
    const tmp = `/tmp/cgr-oidc-${process.pid}`;
    try {
      await Bun.write(tmp, token);
      const proc = Bun.spawn(['chainctl', 'auth', 'login', '--headless',
        '--identity-token', tmp, '--identity', CHAINGUARD_IDENTITY,
        '--audience', 'https://console-api.enforce.dev', '--audience', REGISTRY_AUDIENCE],
        { stdout: 'pipe', stderr: 'pipe' });
      const errText = await new Response(proc.stderr).text();
      const code = await proc.exited;
      if (code !== 0) throw new Error(`chainctl login exited ${code}: ${errText.trim().slice(0, 300) || '(no stderr)'}`);
      chainctlLoginAt = Date.now();
      console.log('[cgr] chainctl logged in via GCP workload identity');
      return true;
    } catch (err) {
      console.error('[cgr] chainctl ambient login failed:', err.message);
      return false;
    } finally {
      await unlink(tmp).catch(() => {});
    }
  })();
  chainctlLoginInFlight.finally(() => { chainctlLoginInFlight = null; });
  return chainctlLoginInFlight;
}

let registryRefreshInFlight = null;
function refreshRegistryTokenViaChainctl() {
  if (registryRefreshInFlight) return registryRefreshInFlight;
  registryRefreshInFlight = (async () => {
    try {
      if (ON_GCP) await ensureChainctlLogin(); // establish an ambient session first
      const proc = Bun.spawn(['chainctl', 'auth', 'token', '--audience', REGISTRY_AUDIENCE], { stdout: 'pipe', stderr: 'pipe' });
      const [text, errText] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text()]);
      const code = await proc.exited;
      if (code !== 0) throw new Error(`chainctl exited ${code}: ${errText.trim().slice(0, 300) || '(no stderr)'}`);
      const token = text.trim();
      if (!token) throw new Error('empty token');
      registryToken = token;
      registryTokenExpiry = parsePlatformTokenExpiry(token);
      return token;
    } catch (err) {
      console.error('chainctl registry token refresh failed:', err.message);
      return null;
    }
  })();
  registryRefreshInFlight.finally(() => { registryRefreshInFlight = null; });
  return registryRefreshInFlight;
}
async function ensureRegistryTokenFresh(minMs = 5 * 60 * 1000) {
  if (!registryToken || (registryTokenExpiry && registryTokenExpiry - Date.now() < minMs)) {
    await refreshRegistryTokenViaChainctl();
  }
  return registryToken;
}

// Authorization header for a libraries.cgr.dev request. Priority:
//   1. user-supplied Basic creds from Settings,
//   2. workload identity: Basic(UIDP : projected OIDC token) — registry does STS,
//   3. bearer from CGR_REGISTRY_TOKEN env or a chainctl-minted registry token.
async function cgrHeaders(req) {
  const user = req.headers.get('x-cgr-user') || '';
  const pass = req.headers.get('x-cgr-pass') || '';
  if (user) return { 'Authorization': 'Basic ' + Buffer.from(`${user}:${pass}`).toString('base64') };

  if (CHAINGUARD_IDENTITY) {
    const now = Date.now();
    if (registryHeaderCache.header && now < registryHeaderCache.refreshAt) return { 'Authorization': registryHeaderCache.header };
    const idToken = await getWorkloadOidcToken(); // K8s projected file, or GCP metadata on Cloud Run
    if (idToken) {
      const header = 'Basic ' + Buffer.from(`${CHAINGUARD_IDENTITY}:${idToken}`).toString('base64');
      registryHeaderCache = { header, refreshAt: now + 60000 };
      return { 'Authorization': header };
    }
    console.warn(`[cgr] CHAINGUARD_IDENTITY set but no workload OIDC token (no file at ${SA_TOKEN_PATH}${ON_GCP ? ', and GCP metadata fetch failed' : ''})`);
  }

  const token = await ensureRegistryTokenFresh();
  return token ? { 'Authorization': `Bearer ${token}` } : {};
}

// Seed the platform token: from env, else mint via chainctl. On Cloud Run,
// refreshPlatformTokenViaChainctl establishes the GCP workload-identity session
// (ensureChainctlLogin) before minting. Relocated here so it runs after the
// registry-auth helpers are initialized.
if (platformToken) {
  platformTokenExpiry = parsePlatformTokenExpiry(platformToken);
  if (platformTokenExpiry) scheduleTokenRefresh();
} else {
  refreshPlatformTokenViaChainctl().then(t => {
    if (t) console.log('Platform token auto-minted via chainctl on startup');
    else console.log('No platform token — paste one in Settings or mount chainctl config');
  });
}

// ── Malware sync ──────────────────────────────────────────────────────────────

const syncState = { running: false, fetched: 0, total: 0, error: null, startedAt: null, finishedAt: null, windowsDone: 0, windowsTotal: 0, cancelled: false, expectedTotal: 0 };

// "Warm" once the local mirror holds a usable dataset — either persisted from a
// previous run or filled by a completed sync. While cold (first fill in progress),
// per-package checks are served live so the tool is useful immediately.
let malwareWarm = db.prepare(`SELECT COUNT(*) AS n FROM malware`).get().n > 0;

function malwareStatus() {
  const counts = db.prepare(`SELECT ecosystem, COUNT(*) AS n, MAX(blocked_at) AS latest FROM malware GROUP BY ecosystem`).all();
  const byEco = Object.fromEntries(counts.map(r => [r.ecosystem, { total: r.n, latest: r.latest }]));
  const total = counts.reduce((s, r) => s + r.n, 0);
  const lastSync = db.prepare(`SELECT value FROM sync_meta WHERE key = 'last_sync_at'`).get();
  const tokenStatus = platformToken
    ? { set: true, expiresAt: platformTokenExpiry ? new Date(platformTokenExpiry).toISOString() : null, audienceOk: tokenAudienceOk(platformToken) }
    : { set: false };
  const enrichCounts = db.prepare(`
    SELECT
      COUNT(*) AS total,
      COUNT(CASE WHEN published_at IS NOT NULL AND published_at NOT IN ('NOT_FOUND','ERROR') THEN 1 END) AS enriched,
      COUNT(CASE WHEN published_at IS NULL THEN 1 END) AS pending,
      COUNT(CASE WHEN published_at IN ('NOT_FOUND','ERROR') THEN 1 END) AS unavailable
    FROM malware
  `).get();
  const vexLastSync = db.prepare(`SELECT value FROM sync_meta WHERE key = 'vex_last_sync_at'`).get();
  const vexCounts = db.prepare(`SELECT ecosystem, COUNT(*) AS n, COUNT(DISTINCT package_name) AS pkgs FROM vex GROUP BY ecosystem`).all();
  // `cves` = distinct CVE ids fixed (one CVE often spans many packages/builds);
  // `fixes` = distinct (package × vulnerability); `total` = raw rows (also spread
  // across build versions); `packages` = distinct packages with ≥1 backport.
  const vexCves = db.prepare(`SELECT COUNT(DISTINCT cve) AS n FROM vex WHERE cve IS NOT NULL AND cve != ''`).get().n;
  const vexFixes = db.prepare(`SELECT COUNT(*) AS n FROM (SELECT 1 FROM vex GROUP BY ecosystem, package_name, vuln_name)`).get().n;
  const vexPackages = db.prepare(`SELECT COUNT(*) AS n FROM (SELECT 1 FROM vex GROUP BY ecosystem, package_name)`).get().n;
  // A handful of statements carry a GHSA but no CVE, so distinct vulnerabilities
  // slightly outnumber distinct CVEs. The bands are counted over CVEs alone so
  // they sum to the `cves` headline they're displayed beside; `vulns` reports the
  // wider figure. Rows are still banded and filterable either way — only this
  // summary is CVE-restricted.
  const vexVulns = db.prepare(`
    SELECT COUNT(DISTINCT COALESCE(NULLIF(cve, ''), ghsa)) AS n FROM vex
    WHERE COALESCE(NULLIF(cve, ''), ghsa) IS NOT NULL
  `).get().n;
  // Unresolved ids (sentinels, or not yet enriched) fall into UNKNOWN so the
  // bands always sum to the headline rather than silently dropping rows.
  const vexSevRows = db.prepare(`
    SELECT COALESCE(s.severity, 'UNKNOWN') AS severity, COUNT(*) AS n FROM (
      SELECT DISTINCT cve AS id FROM vex WHERE cve IS NOT NULL AND cve != ''
    ) v
    LEFT JOIN cve_severity s ON s.vuln_id = v.id
    GROUP BY 1
  `).all();
  const vexBySeverity = Object.fromEntries(SEVERITY_BANDS.map(b => [b, 0]));
  for (const r of vexSevRows) vexBySeverity[normSeverityBand(r.severity)] += r.n;
  const vexSevCounts = db.prepare(`
    SELECT
      COUNT(*) AS total,
      COUNT(CASE WHEN s.severity IS NOT NULL AND s.severity NOT IN ('NOT_FOUND','ERROR') THEN 1 END) AS enriched,
      COUNT(CASE WHEN s.severity IS NULL THEN 1 END) AS pending,
      COUNT(CASE WHEN s.severity IN ('NOT_FOUND','ERROR') THEN 1 END) AS unavailable
    FROM (
      SELECT DISTINCT COALESCE(NULLIF(cve, ''), ghsa) AS id FROM vex
      WHERE COALESCE(NULLIF(cve, ''), ghsa) IS NOT NULL
    ) v
    LEFT JOIN cve_severity s ON s.vuln_id = v.id
  `).get();
  const vex = {
    warm: vexWarm,
    cves: vexCves,
    vulns: vexVulns,
    fixes: vexFixes,
    packages: vexPackages,
    total: vexCounts.reduce((s, r) => s + r.n, 0),
    byEco: Object.fromEntries(vexCounts.map(r => [r.ecosystem, { statements: r.n, packages: r.pkgs }])),
    bySeverity: vexBySeverity,
    severity: { ...vexSevCounts, state: { ...vexSevState } },
    lastSyncAt: vexLastSync?.value || null,
  };
  return { total, byEco, lastSyncAt: lastSync?.value || null, sync: { ...syncState }, platformToken: tokenStatus, enrich: { ...enrichCounts, state: { ...enrichState } }, vex };
}

// The same headline the status endpoint reports, narrowed to a browse filter.
// `where`/`args` must only reference `vex` columns, so no severity join is
// needed to scope the subqueries. Bands are counted over distinct CVEs, matching
// how the global figures are built.
function vexBrowseSummary(where, args) {
  const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
  const and = where.length ? `AND ${where.join(' AND ')}` : '';
  const cves = db.prepare(`SELECT COUNT(DISTINCT cve) AS n FROM vex WHERE cve IS NOT NULL AND cve != '' ${and}`).get(...args).n;
  const vulns = db.prepare(`
    SELECT COUNT(DISTINCT COALESCE(NULLIF(cve, ''), ghsa)) AS n FROM vex
    WHERE COALESCE(NULLIF(cve, ''), ghsa) IS NOT NULL ${and}
  `).get(...args).n;
  const packages = db.prepare(`SELECT COUNT(*) AS n FROM (SELECT 1 FROM vex ${whereSql} GROUP BY ecosystem, package_name)`).get(...args).n;
  const fixes = db.prepare(`SELECT COUNT(*) AS n FROM (SELECT 1 FROM vex ${whereSql} GROUP BY ecosystem, package_name, vuln_name)`).get(...args).n;
  const sevRows = db.prepare(`
    SELECT s.severity AS severity, COUNT(*) AS n FROM (
      SELECT DISTINCT cve AS id FROM vex WHERE cve IS NOT NULL AND cve != '' ${and}
    ) v
    LEFT JOIN cve_severity s ON s.vuln_id = v.id
    GROUP BY 1
  `).all(...args);
  const bySeverity = Object.fromEntries(SEVERITY_BANDS.map(b => [b, 0]));
  let pending = 0;
  for (const r of sevRows) {
    bySeverity[normSeverityBand(r.severity)] += r.n;
    if (r.severity === null) pending += r.n;
  }
  return { cves, vulns, fixes, packages, bySeverity, pending };
}

const SCOPE_NORM = { 'MALWARE_SCOPE_VERSION': 'version', 'MALWARE_SCOPE_PACKAGE': 'package', 'MALWARE_SCOPE_UNKNOWN': '' };
function normScope(s) { return SCOPE_NORM[s] ?? s ?? ''; }

function insertItems(items, ecoName) {
  const tx = db.transaction(rows => {
    for (const it of rows) {
      insertMalware.run(
        it.package_name ?? it.packageName,
        it.version ?? '',
        normScope(it.scope),
        it.malid ?? '',
        it.source ?? null,
        it.blocked_at ?? it.blockedAt,
        ecoName, // always the queried ecosystem — the API returns inconsistent casing
                 // (e.g. 'pypi' vs 'PyPI') in the item field, which the read path never matches
        JSON.stringify(it.reason || []),
        it.description ?? null,
      );
    }
  });
  tx(items);
  syncState.fetched += items.length;
}

const CONSOLE_API_BASE = 'https://console-api.enforce.dev';
const MALWARE_API_BASE = `${CONSOLE_API_BASE}/libraries/v1/malware/blocklist`;
const MALWARE_EPOCH = '2026-01-01T00:00:00Z';

// Generic console-api GET with 401→chainctl-refresh and transient-5xx/429 retry.
async function consoleApiGet(path, params, ctx = '') {
  const qs = params ? `?${params}` : '';
  for (let attempt = 1; ; attempt++) {
    let res = await fetch(`${CONSOLE_API_BASE}${path}${qs}`, { headers: { Authorization: `Bearer ${platformToken}` } });
    if (res.status === 401) {
      const refreshed = await refreshPlatformTokenViaChainctl();
      if (!refreshed) throw new Error(`HTTP 401 from console-api (${ctx}) — token refresh failed`);
      res = await fetch(`${CONSOLE_API_BASE}${path}${qs}`, { headers: { Authorization: `Bearer ${platformToken}` } });
    }
    if (res.ok) return res.json();
    if ((res.status >= 500 || res.status === 429) && attempt <= 3) { await new Promise(r => setTimeout(r, 1000 * attempt)); continue; }
    const body = await res.text().catch(() => '');
    throw new Error(`HTTP ${res.status} from console-api (${ctx})${body ? `: ${body.slice(0, 200)}` : ''}`);
  }
}

// ── Libraries catalog ───────────────────────────────────────────────────────
// The catalog is the authoritative built-from-source set: every entry is
// SOURCE_TYPE_INTERNAL, so presence means Chainguard built that version.
// `createdAt` is when the entry was written and `updatedAt` when it last
// changed; for anything built since the catalog was backfilled in May 2026
// createdAt lands within seconds of the real build, but older entries all read
// as May 2026. The signed build time lives in the SLSA provenance instead (see
// the attestations section below). There is no per-version route (it 404s), so
// the whole version list is the smallest request we can make; a boto3-scale
// package runs ~680 KB over 2000 versions, hence the cache — the same package
// gets looked up repeatedly in a session, and both the Maven and PyPI tabs hit
// this path.
const pep503 = name => name.toLowerCase().replace(/[-_.]+/g, '-');
const CATALOG_TTL = 10 * 60 * 1000;
const CATALOG_CACHE_MAX = 100;
const catalogCache = new Map(); // artifact id → { at, items }

async function librariesCatalogVersions(id) {
  const hit = catalogCache.get(id);
  if (hit && Date.now() - hit.at < CATALOG_TTL) return hit.items;
  const items = [];
  let pageToken = '';
  for (let i = 0; i < 50; i++) { // safety cap against a runaway paging loop
    const params = new URLSearchParams({ page_size: '1000' });
    if (pageToken) params.set('page_token', pageToken);
    let data;
    try {
      data = await consoleApiGet(`/libraries/v1/artifacts/${encodeURIComponent(id)}/versions`, params, `catalog ${id}`);
    } catch (err) {
      if (/HTTP 404/.test(err.message)) break; // not in the catalog → nothing built
      throw err;
    }
    for (const it of (data.items || [])) if (it.version) items.push(it);
    pageToken = data.nextPageToken || data.next_page_token || '';
    if (!pageToken) break;
  }
  if (catalogCache.size >= CATALOG_CACHE_MAX) catalogCache.delete(catalogCache.keys().next().value);
  catalogCache.set(id, { at: Date.now(), items });
  return items;
}

// NuGet v3 clients find the package-content (flat container) base address in
// the feed's service index. It is the same for every caller, so resolve it once
// on the first authorised request and keep it. Returns { url } or { status }.
const NUGET_SERVICE_INDEX = 'https://libraries.cgr.dev/dotnet/v3/index.json';
let nugetBaseCache = null;
async function nugetPackageBase(headers) {
  if (nugetBaseCache) return { url: nugetBaseCache };
  const res = await fetch(NUGET_SERVICE_INDEX, { headers });
  if (!res.ok) return { status: res.status };
  const data = await res.json();
  const entry = (data.resources || []).find(r => String(r['@type'] || '').startsWith('PackageBaseAddress'));
  if (!entry?.['@id']) throw new Error('no PackageBaseAddress in service index');
  nugetBaseCache = entry['@id'].endsWith('/') ? entry['@id'] : `${entry['@id']}/`;
  return { url: nugetBaseCache };
}

// ── Libraries cooldown policy ───────────────────────────────────────────────
// Chainguard withholds package versions younger than a per-ecosystem "cooldown"
// window, measuring age to midnight UTC rather than the live clock: a version is
// withheld until it was published on or before 00:00 UTC today minus
// cooldown_days, so the real wait runs cooldown_days to cooldown_days + 1. The
// window comes from the org's policy bindings; we resolve it once and cache it
// so the UI can badge in-cooldown versions. Set LIBRARIES_ORG to the org name
// or group UIDP to enable this; when unset the feature is off (no badges).
const LIBRARIES_ORG = process.env.LIBRARIES_ORG || null;
const POLICY_ECO_MAP = { JAVASCRIPT: 'npm', PYTHON: 'pypi', JAVA: 'maven', DOTNET: 'nuget' };
const POLICY_TTL = 5 * 60 * 1000;
let policyCache = { at: 0, data: null };

// Fallback cooldown windows for when the API returns no policy bindings — e.g. a
// K8s workload identity that can't read Libraries policies. Per-ecosystem
// COOLDOWN_DAYS_NPM/PYPI/MAVEN/NUGET, else the uniform COOLDOWN_DAYS. (0/unset = none.)
const COOLDOWN_ENV = {
  npm: Number(process.env.COOLDOWN_DAYS_NPM) || null,
  pypi: Number(process.env.COOLDOWN_DAYS_PYPI) || null,
  maven: Number(process.env.COOLDOWN_DAYS_MAVEN) || null,
  nuget: Number(process.env.COOLDOWN_DAYS_NUGET) || null,
};
const COOLDOWN_DAYS_DEFAULT = Number(process.env.COOLDOWN_DAYS) || null;

async function resolveLibrariesParent() {
  if (/^[0-9a-f]{40}$/i.test(LIBRARIES_ORG)) return LIBRARIES_ORG;
  const data = await consoleApiGet('/iam/v1/groups', new URLSearchParams({ name: LIBRARIES_ORG }), 'group resolve');
  return (data.items || []).find(g => g.name === LIBRARIES_ORG)?.id || null;
}

async function librariesPolicyData() {
  if (policyCache.data && Date.now() - policyCache.at < POLICY_TTL) return policyCache.data;
  const result = { enabled: false, org: LIBRARIES_ORG, ecosystems: {} };
  if (!LIBRARIES_ORG) return result; // no org configured → feature off
  if (!platformToken) return result; // no token → feature off (don't cache)
  try {
    const parent = await resolveLibrariesParent();
    if (!parent) { console.warn(`[libraries-policy] could not resolve org '${LIBRARIES_ORG}'`); return result; }
    const [bindings, policies] = await Promise.all([
      consoleApiGet('/libraries/v1/policy-bindings', new URLSearchParams({ parent_id: parent }), 'policy-bindings'),
      consoleApiGet('/libraries/v1/policies', new URLSearchParams({ parent_id: parent }), 'policies'),
    ]);
    const byId = new Map((policies.items || []).map(p => [p.id, p]));
    for (const b of (bindings.items || [])) {
      const eco = POLICY_ECO_MAP[b.ecosystem];
      if (!eco) continue;
      const pol = byId.get(b.policy);
      result.ecosystems[eco] = {
        cooldownDays: pol?.cooldownDays ?? 7, // Chainguard system default when unset; 0 disables
        policyName: pol?.name || null,
        mode: (b.mode || '').replace('LIBRARY_POLICY_BINDING_MODE_', ''),
      };
    }
    const fromApi = Object.keys(result.ecosystems);
    // Fill any ecosystem the API didn't return (e.g. identity lacks policy-read)
    // from the env fallback so the UI can still badge in-cooldown versions.
    for (const eco of ['npm', 'pypi', 'maven', 'nuget']) {
      if (result.ecosystems[eco]) continue;
      const days = COOLDOWN_ENV[eco] ?? COOLDOWN_DAYS_DEFAULT;
      if (days != null) result.ecosystems[eco] = { cooldownDays: days, policyName: 'env fallback', mode: 'DEFAULT' };
    }
    console.log(`[libraries-policy] parent=${parent} bindings=${(bindings.items || []).length} policies=${(policies.items || []).length}; from API: [${fromApi.join(',') || 'none'}]; effective: [${Object.keys(result.ecosystems).join(',') || 'none'}]`);
    result.enabled = Object.keys(result.ecosystems).length > 0;
    result.parent = parent;
    policyCache = { at: Date.now(), data: result };
  } catch (err) {
    console.error('[libraries-policy] fetch failed:', err.message);
  }
  return result;
}

// ── Libraries policy management (policies tab) ──────────────────────────────
// Reads go straight to console-api. The policy API has no documented REST write
// routes, so writes run `chainctl libraries policy …`, which also gives us
// chainctl's merge semantics for block/allow lists. Both use whatever identity
// the server's chainctl holds, so writes are refused unless the request comes
// from loopback or POLICY_ADMIN=1 is set — the deployed instance has no login.
const POLICY_ECOSYSTEMS = ['JAVASCRIPT', 'PYTHON', 'JAVA', 'DOTNET', 'GO'];
const BINDING_MODE_UI = { LIBRARY_POLICY_BINDING_MODE_ENFORCED: 'ENFORCE', LIBRARY_POLICY_BINDING_MODE_LOG: 'PREVIEW' };
const ORG_ID_RE = /^[0-9a-f]{40}$/;
const POLICY_ID_RE = /^[0-9a-f]{40}(\/[0-9a-f]{16})+$/;
const POLICY_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/;
const PURL_RE = /^pkg:[a-z]+\/[^\s,"]+$/;
const POLICY_OVERVIEW_TTL = 60 * 1000;
let policyOverviewCache = { at: 0, data: null };

function policyWritesAllowed(req, srv) {
  if (process.env.POLICY_ADMIN === '1') return true;
  const ip = srv?.requestIP(req)?.address || '';
  return ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1';
}

const bindingView = b => ({
  id: b.id, policy: b.policy, ecosystem: b.ecosystem,
  mode: BINDING_MODE_UI[b.mode] || (b.mode || '').replace('LIBRARY_POLICY_BINDING_MODE_', ''),
});

async function policyOrgs() {
  const data = await consoleApiGet('/iam/v1/groups', null, 'groups');
  return (data.items || [])
    .filter(g => ORG_ID_RE.test(g.id))
    .map(g => ({ id: g.id, name: g.name, customer: g.kind === 'ORG_KIND_CUSTOMER' }))
    .sort((a, b) => a.name.localeCompare(b.name));
}

async function policyOrgData(org) {
  const params = new URLSearchParams({ parent_id: org });
  const [policies, bindings] = await Promise.all([
    consoleApiGet('/libraries/v1/policies', params, `policies ${org}`),
    consoleApiGet('/libraries/v1/policy-bindings', params, `policy-bindings ${org}`),
  ]);
  return { policies: policies.items || [], bindings: (bindings.items || []).map(bindingView) };
}

// Every org's bindings joined to their policies' cooldown windows.
async function policyOverview() {
  if (policyOverviewCache.data && Date.now() - policyOverviewCache.at < POLICY_OVERVIEW_TTL) return policyOverviewCache.data;
  const orgs = await policyOrgs();
  const rows = new Array(orgs.length);
  let next = 0;
  async function worker() {
    while (next < orgs.length) {
      const i = next++;
      const org = orgs[i];
      try {
        const { policies, bindings } = await policyOrgData(org.id);
        const byId = new Map(policies.map(p => [p.id, p]));
        rows[i] = { ...org, bindings: bindings.map(b => {
          const p = byId.get(b.policy);
          return { ...b, policyName: p?.name || null, policyType: p?.policyType || null, cooldownDays: p?.cooldownDays ?? null };
        }) };
      } catch (err) {
        rows[i] = { ...org, error: err.message.replace(/^HTTP (\d+).*/s, 'HTTP $1') };
      }
    }
  }
  await Promise.all(Array.from({ length: 6 }, worker));
  const data = { orgs: rows };
  policyOverviewCache = { at: Date.now(), data };
  return data;
}

async function chainctlRun(args) {
  if (ON_GCP) await ensureChainctlLogin();
  const proc = Bun.spawn(['chainctl', ...args], { stdin: 'ignore', stdout: 'pipe', stderr: 'pipe' });
  const timer = setTimeout(() => proc.kill(), 60 * 1000);
  const [stdout, stderr, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
  clearTimeout(timer);
  console.log(`[policies] chainctl ${args.join(' ')} → exit ${code}`);
  if (code !== 0) throw new Error((stderr || stdout).trim().slice(0, 500) || `chainctl exited ${code}`);
  return stdout.trim();
}

// Validate an action body and translate it to chainctl arguments. Values always
// travel as --flag=value so a leading '-' can't be read as a flag.
function policyActionArgs(body) {
  const fail = msg => { throw Object.assign(new Error(msg), { status: 400 }); };
  const { action, org } = body;
  if (!ORG_ID_RE.test(org || '')) fail('org must be an organization id');
  const parent = `--parent=${org}`;
  const policy = () => {
    if (!POLICY_ID_RE.test(body.policy || '')) fail('policy must be a policy id');
    return body.policy;
  };
  const cooldown = v => {
    const n = Number(v);
    if (!Number.isInteger(n) || n < 0 || n > 30) fail('cooldown days must be a whole number from 0 to 30');
    return `--cooldown-days=${n}`;
  };
  const ecoMode = () => {
    if (!POLICY_ECOSYSTEMS.includes(body.ecosystem)) fail(`ecosystem must be one of ${POLICY_ECOSYSTEMS.join(', ')}`);
    if (!['ENFORCE', 'PREVIEW'].includes(body.mode)) fail('mode must be ENFORCE or PREVIEW');
    return [`--ecosystem=${body.ecosystem}`, `--mode=${body.mode}`];
  };
  const purl = p => { if (!PURL_RE.test(p || '')) fail(`invalid purl: ${p}`); return p; };
  const description = d => {
    if (typeof d !== 'string' || d.length > 500) fail('description must be text up to 500 characters');
    return `--description=${d}`;
  };
  const allow = a => {
    const parts = [`purl=${purl(a.purl)}`];
    if (a.overrideCooldown) parts.push('override-cooldown=true');
    if (a.overrideMalware) {
      const j = (a.justification || '').trim();
      if (!j) fail('a malware override needs a justification');
      if (/["\n]/.test(j)) fail('justification cannot contain double quotes or newlines');
      parts.push('override-malware=true', `justification="${j}"`);
    }
    if (parts.length === 1) fail('an allow entry must override the cooldown, the malware gate, or both');
    return `--allow=${parts.join(',')}`;
  };

  switch (action) {
    case 'create': {
      if (!POLICY_NAME_RE.test(body.name || '')) fail('name must be letters, digits, ".", "_" or "-" (max 63)');
      const args = ['libraries', 'policy', 'create', `--name=${body.name}`, parent, '-o', 'json'];
      if (body.cooldownDays !== '' && body.cooldownDays != null) args.push(cooldown(body.cooldownDays));
      if (body.description) args.push(description(body.description));
      return args;
    }
    case 'update': {
      const args = ['libraries', 'policy', 'update', policy(), parent, '-o', 'json'];
      if (body.cooldownDays !== undefined && body.cooldownDays !== '') args.push(cooldown(body.cooldownDays));
      if (body.description !== undefined) args.push(description(body.description));
      for (const p of body.addBlock || []) args.push(`--block=purl=${purl(p)}`);
      for (const p of body.removeBlock || []) args.push(`--remove-block=${purl(p)}`);
      for (const a of body.addAllow || []) args.push(allow(a));
      for (const p of body.removeAllow || []) args.push(`--remove-allow=${purl(p)}`);
      if (args.length === 7) fail('nothing to update');
      return args;
    }
    case 'delete':
      return ['libraries', 'policy', 'delete', policy(), parent];
    case 'bind':
      return ['libraries', 'policy', 'enable', policy(), parent, ...ecoMode(), '-o', 'json'];
    case 'unbind':
      return ['libraries', 'policy', 'disable', policy(), parent, ...ecoMode()];
    default:
      fail(`unknown action: ${action}`);
  }
}

async function policyAction(body) {
  const args = policyActionArgs(body);
  let output;
  try {
    output = body.action === 'bind' ? await policyRebind(body, args) : await chainctlRun(args);
  } finally {
    policyOverviewCache = { at: 0, data: null };
    policyCache = { at: 0, data: null }; // the cooldown badges read this
  }
  return output;
}

// `enable` refuses when the (org, ecosystem) already has a binding to another
// policy, and a binding's policy can't be changed in place. Delete the old
// binding, create the new one, and put the old one back if that fails.
async function policyRebind(body, args) {
  const { bindings } = await policyOrgData(body.org);
  const current = bindings.find(b => b.ecosystem === body.ecosystem && b.mode === body.mode);
  if (!current || current.policy === body.policy) return chainctlRun(args);
  await chainctlRun(['libraries', 'policy', 'binding', 'delete', current.id]);
  try {
    return await chainctlRun(args);
  } catch (err) {
    const restore = args.map(a => a === body.policy ? current.policy : a);
    const restored = await chainctlRun(restore).then(() => true, () => false);
    throw new Error(`${err.message} (${restored ? 'restored the previous binding' : 'could not restore the previous binding'})`);
  }
}

// Parse a Package URL (purl) -> { type, name, version }; handles percent-encoded
// scoped npm names and maven namespace/name joined with '/'.
function parsePurl(purl) {
  const m = /^pkg:([^/]+)\/(.+)$/.exec(purl || '');
  if (!m) return null;
  const rest = m[2].split('?')[0];
  const at = rest.lastIndexOf('@');
  if (at < 0) return null;
  return { type: m[1], name: decodeURIComponent(rest.slice(0, at)), version: decodeURIComponent(rest.slice(at + 1)) };
}
// Canonicalise a package name so maven's group:artifact and purl's group/artifact compare equal.
const canonName = n => (n || '').replace(/[:/]+/g, '/');

// Authoritative per-version unblock times from the org's own blocked-pull events
// (cooldown reason only). Sparse - only versions the org actually pulled. 60s memo.
const AUTH_COOLDOWN_TTL = 60 * 1000;
const POLICY_ENUM = { npm: 'JAVASCRIPT', pypi: 'PYTHON', maven: 'JAVA', nuget: 'DOTNET' };
const authCooldownCache = new Map(); // `${eco} ${pkg}` -> { at, map }
async function authoritativeCooldown(eco, pkg) {
  if (!LIBRARIES_ORG || !platformToken || !pkg) return {};
  const cacheKey = `${eco} ${pkg}`;
  const hit = authCooldownCache.get(cacheKey);
  if (hit && Date.now() - hit.at < AUTH_COOLDOWN_TTL) return hit.map;
  const map = {};
  try {
    const parent = await resolveLibrariesParent();
    if (!parent) return map;
    const filterName = eco === 'maven' ? pkg.split(':').pop() : pkg; // purl name = artifactId for maven
    const data = await consoleApiGet('/libraries/v1/blocked-packages',
      new URLSearchParams({ parent_id: parent, package_name: filterName, page_size: '1000' }), `blocked ${eco} ${pkg}`);
    const want = canonName(pkg);
    for (const it of (data.items || [])) {
      if (it.reason !== 'cooldown' || !it.unblocksAt) continue;
      if (POLICY_ENUM[eco] && it.ecosystem && it.ecosystem !== POLICY_ENUM[eco]) continue;
      const p = parsePurl(it.purl);
      if (!p || (eco === 'nuget' ? canonName(p.name).toLowerCase() !== want.toLowerCase() : canonName(p.name) !== want)) continue;
      map[p.version] = it.unblocksAt;
    }
    authCooldownCache.set(cacheKey, { at: Date.now(), map });
  } catch (err) {
    console.error(`[cooldown] blocked-packages fetch failed for ${eco} ${pkg}: ${err.message}`);
  }
  return map;
}

// UI ecosystem key → malware DB ecosystem name.
const MALWARE_ECO_DB = { npm: 'npm', maven: 'Maven', pypi: 'PyPI', nuget: 'NuGet' };

// Distinct-source facet cache (see /api/cgr-malware/sources).
const SOURCES_TTL = 60 * 1000;
let sourcesCache = { at: 0, rows: null };

// Identity key matching the malware PRIMARY KEY (normalised the same way insertItems stores).
const malKey = (pkg, ver, malid, blockedAt) => `${pkg}\u0000${ver ?? ''}\u0000${malid ?? ''}\u0000${blockedAt}`;

// GET one blocklist page with 401→chainctl-refresh and transient-5xx/429 retry. Returns parsed JSON.
async function malwareApiGet(params, ctx = '') {
  for (let attempt = 1; ; attempt++) {
    let res = await fetch(`${MALWARE_API_BASE}?${params}`, { headers: { Authorization: `Bearer ${platformToken}` } });
    if (res.status === 401) {
      console.log(`Token expired mid-sync${ctx ? ` (${ctx})` : ''}, attempting chainctl refresh…`);
      const refreshed = await refreshPlatformTokenViaChainctl();
      if (!refreshed) throw new Error('HTTP 401 from Platform API — token expired and chainctl refresh failed');
      res = await fetch(`${MALWARE_API_BASE}?${params}`, { headers: { Authorization: `Bearer ${platformToken}` } });
    }
    if (res.ok) return res.json();

    // Non-OK: capture body + context so recurrences are diagnosable.
    const bodyText = await res.text().catch(() => '<unreadable body>');
    const reqId = res.headers.get('x-request-id') || res.headers.get('x-amzn-requestid') || res.headers.get('cf-ray') || null;
    console.error(`[malware-sync] HTTP ${res.status} from Platform API — ${ctx}${reqId ? ` reqId=${reqId}` : ''}\n  url:  ${MALWARE_API_BASE}?${params}\n  body: ${bodyText.slice(0, 1000)}`);
    if ((res.status >= 500 || res.status === 429) && attempt <= 3) {
      const backoff = 1000 * attempt;
      console.warn(`[malware-sync] transient ${res.status}, retrying in ${backoff}ms (attempt ${attempt}/3)…`);
      await new Promise(r => setTimeout(r, backoff));
      continue;
    }
    let msg = `HTTP ${res.status} from Platform API`;
    if (bodyText && bodyText !== '<unreadable body>') msg += `: ${bodyText.slice(0, 300)}`;
    throw new Error(msg);
  }
}

// Authoritative count of entries with blocked_at >= since (the API respects `since`, ignores `until`).
async function malwareTotalCountSince(apiName, since) {
  const data = await malwareApiGet(new URLSearchParams({ ecosystem: apiName, pageSize: '1', since }), `${apiName} count ${since.slice(0, 10)}`);
  return Number(data.totalCount || 0);
}

// Page through every entry with blocked_at >= since (newest-first), invoking onPage(items) per page.
async function malwarePageThrough(apiName, since, onPage) {
  let pageToken = null;
  while (!syncState.cancelled) {
    const params = new URLSearchParams({ ecosystem: apiName, pageSize: '500', since });
    if (pageToken) params.set('pageToken', pageToken);
    const data = await malwareApiGet(params, `${apiName} since=${since}`);
    const items = data.items || [];
    onPage(items);
    if (!data.nextPageToken || items.length === 0) break;
    pageToken = data.nextPageToken;
  }
}

// Monthly boundaries [epoch, …, now+1d] used to localise which month(s) changed.
function malwareMonthBoundaries() {
  const bs = [];
  let cursor = new Date(MALWARE_EPOCH);
  const end = new Date(Date.now() + 86400000);
  while (cursor < end) { bs.push(cursor.toISOString()); const n = new Date(cursor); n.setUTCMonth(n.getUTCMonth() + 1); cursor = n; }
  bs.push(end.toISOString());
  return bs;
}

// The delta add-pass only inserts, so upstream REMOVALS (e.g. cleared false positives)
// aren't dropped locally — and the blocklist API has no removal/updated_at feed. We detect
// them by comparing counts within a recent HORIZON window only (removals are recent):
//   - Windowing (not global totals) avoids re-triggering forever on ancient drift and on
//     totalCount noise, which fluctuates ±tens on the live ~351k npm feed.
//   - A small margin absorbs that noise + the add-pass racing the live feed, so only a
//     genuine removal batch (local exceeding upstream in-window beyond the noise) reconciles.
// When it does fire, it re-fetches [horizon → now], upserts (preserves published_at), and
// deletes any local row in-window absent upstream. Older drift is a job for a full resync.
async function reconcileMalwareRemovals(apiName, dbName) {
  const HORIZON_DAYS = 21;
  const horizon = new Date(Date.now() - HORIZON_DAYS * 86400000).toISOString();
  const upstreamRecent = await malwareTotalCountSince(apiName, horizon);
  const localRecent = db.prepare(`SELECT COUNT(*) AS n FROM malware WHERE ecosystem = ? AND blocked_at >= ?`).get(dbName, horizon).n;
  const margin = Math.max(25, Math.round(upstreamRecent * 0.001));
  // local exceeding upstream in-window beyond the noise margin ⇒ real removals to reconcile.
  // Otherwise it's just new adds / count jitter → nothing to do (add-pass handles adds).
  if (localRecent <= upstreamRecent + margin) return;

  const repairFrom = horizon;
  const expected = upstreamRecent;
  console.log(`[${dbName}] reconcile: recent-window local ${localRecent} > upstream ${upstreamRecent} (+${margin} margin) — re-syncing ${repairFrom.slice(0, 10)} → now`);

  // Fetch the repair range. CRITICAL: only proceed to the delete step if the page-through
  // was COMPLETE — an incomplete fetch (e.g. truncated by a mid-flight token refresh) would
  // make us delete rows that actually exist upstream. Verify fetched vs expected; retry on short.
  const tolerance = Math.max(20, Math.round(expected * 0.01));
  let upstreamKeys = null;
  for (let attempt = 1; attempt <= 3 && !syncState.cancelled; attempt++) {
    await ensurePlatformTokenFresh(); // avoid a mid-page-through 401 on long ranges
    const keys = new Set();
    await malwarePageThrough(apiName, repairFrom, (items) => {
      for (const it of items) keys.add(malKey(it.packageName, it.version, it.malid, it.blockedAt));
      insertItems(items, dbName);
    });
    if (syncState.cancelled) return;
    console.log(`[${dbName}] reconcile: fetched ${keys.size} unique keys (expected ~${expected}, gate ${expected - tolerance}) attempt ${attempt}`);
    if (keys.size >= expected - tolerance) { upstreamKeys = keys; break; }
    console.warn(`[${dbName}] reconcile: fetched ${keys.size} < expected ${expected} (attempt ${attempt}/3) — retrying before delete`);
  }
  if (!upstreamKeys) {
    // Never delete against an incomplete set — leave the (already-upserted) adds and bail.
    console.error(`[${dbName}] reconcile: fetch stayed short after retries — skipping delete to avoid over-removal; will retry next sync`);
    return;
  }

  const localRows = db.prepare(`SELECT package_name, version, malid, blocked_at FROM malware WHERE ecosystem = ? AND blocked_at >= ?`).all(dbName, repairFrom);
  const delStmt = db.prepare(`DELETE FROM malware WHERE ecosystem = ? AND package_name = ? AND version = ? AND malid = ? AND blocked_at = ?`);
  let removed = 0;
  db.transaction(() => {
    for (const r of localRows) {
      if (!upstreamKeys.has(malKey(r.package_name, r.version, r.malid, r.blocked_at))) {
        delStmt.run(dbName, r.package_name, r.version, r.malid, r.blocked_at);
        removed++;
      }
    }
  })();
  console.log(`[${dbName}] reconcile: removed ${removed} stale record(s)`);
}

// Lazy per-package reconcile. The blocklist API has no removal feed, so a lone
// cleared entry (below the batch-reconcile noise margin) can linger locally until
// a full resync. But the API filters by packageName, so we can cheaply verify one
// package on demand: fetch its upstream entries, upsert them (ON CONFLICT preserves
// published_at), and drop any local row for that package no longer upstream. This
// self-heals the interactive "I'm looking at package X" case without a full sync.
// Best-effort: throws on API failure so the caller can fall back to local rows.
// A short per-(eco,pkg) TTL avoids hammering the API on repeat views.
const PKG_RECONCILE_TTL = 5 * 60 * 1000;
const pkgReconciledAt = new Map(); // `${ecoDbName}\u0000${pkg}` → last-reconciled epoch ms

// Fetch every upstream blocklist entry for one package (paginated).
async function fetchPackageBlocklist(apiName, pkg) {
  const items = [];
  let pageToken = null;
  do {
    const params = new URLSearchParams({ ecosystem: apiName, packageName: pkg, pageSize: '500' });
    if (pageToken) params.set('pageToken', pageToken);
    const data = await malwareApiGet(params, `pkg-check ${apiName} ${pkg}`);
    for (const it of (data.items || [])) items.push(it);
    pageToken = data.nextPageToken || null;
  } while (pageToken);
  return items;
}

// Live, read-only per-package lookup used while the mirror is cold (first fill in
// progress) so the UI shows correct results immediately instead of sparse local
// data. Returns rows in the same shape as the DB read path. 60s memo.
const LIVE_LOOKUP_TTL = 60 * 1000;
const liveLookupCache = new Map(); // `${dbName} ${pkg}` -> { at, rows }
async function liveMalwareLookup(dbName, apiName, pkg) {
  if (!platformToken || !pkg) return null;
  const key = `${dbName} ${pkg}`;
  const hit = liveLookupCache.get(key);
  if (hit && Date.now() - hit.at < LIVE_LOOKUP_TTL) return hit.rows;
  const items = await fetchPackageBlocklist(apiName, pkg);
  const rows = items.map(it => ({
    package_name: it.packageName, version: it.version ?? '', scope: normScope(it.scope),
    malid: it.malid ?? '', source: it.source ?? null, blocked_at: it.blockedAt,
    reason: it.reason || [], description: it.description ?? null,
  }));
  liveLookupCache.set(key, { at: Date.now(), rows });
  return rows;
}

async function reconcilePackage(ecoDbName, apiName, pkg) {
  // Skip when unauthenticated (avoid a chainctl mint storm on the read path) or
  // mid-sync (the running sync is already rewriting this ecosystem).
  if (!platformToken || !pkg || syncState.running) return;
  const cacheKey = `${ecoDbName}\u0000${pkg}`;
  const last = pkgReconciledAt.get(cacheKey);
  if (last && Date.now() - last < PKG_RECONCILE_TTL) return;

  // Fetch every upstream entry for this package (paginated — single packages are
  // usually one page, but long histories can exceed pageSize).
  const items = await fetchPackageBlocklist(apiName, pkg);
  const upstreamKeys = new Set(items.map(it => malKey(it.packageName, it.version, it.malid, it.blockedAt)));

  // Reached only if the full page-through succeeded (malwareApiGet throws otherwise),
  // so upstreamKeys is complete and safe to delete against.
  const localRows = db.prepare(`SELECT version, malid, blocked_at FROM malware WHERE ecosystem = ? AND package_name = ?`).all(ecoDbName, pkg);
  const delStmt = db.prepare(`DELETE FROM malware WHERE ecosystem = ? AND package_name = ? AND version = ? AND malid = ? AND blocked_at = ?`);
  let inserted = 0, removed = 0;
  db.transaction(() => {
    for (const it of items) {
      const res = insertMalware.run(
        it.packageName, it.version ?? '', normScope(it.scope), it.malid ?? '',
        it.source ?? null, it.blockedAt, ecoDbName,
        JSON.stringify(it.reason || []), it.description ?? null,
      );
      if (res.changes) inserted++;
    }
    for (const r of localRows) {
      if (!upstreamKeys.has(malKey(pkg, r.version, r.malid, r.blocked_at))) {
        delStmt.run(ecoDbName, pkg, r.version, r.malid, r.blocked_at);
        removed++;
      }
    }
  })();
  pkgReconciledAt.set(cacheKey, Date.now());
  if (removed || inserted) console.log(`[pkg-check] reconciled ${ecoDbName} ${pkg}: +${inserted} upserted, -${removed} stale`);
}

async function runMalwareSync({ token, full = false }) {
  if (syncState.running) throw new Error('Sync already in progress');
  if (!token) throw new Error('No platform token available');
  Object.assign(syncState, {
    running: true, fetched: 0, total: 0, error: null,
    startedAt: new Date().toISOString(), finishedAt: null,
    windowsDone: 0, windowsTotal: 0, cancelled: false, expectedTotal: 0,
  });
  await ensurePlatformTokenFresh(); // avoid a mid-sync 401 truncating a page-through

  // For a full/cold rebuild, probe the upstream total up front so /readyz can
  // report a warmup percentage/ETA. Cheap (one pageSize=1 call per ecosystem);
  // skipped for delta syncs where it isn't worth the latency.
  if (full || !malwareWarm) {
    try {
      let expected = 0;
      for (const { apiName } of PLATFORM_ECOSYSTEMS) expected += await malwareTotalCountSince(apiName, MALWARE_EPOCH);
      syncState.expectedTotal = expected;
    } catch { /* best-effort; percentage just stays unknown */ }
  }

  async function syncOneEcosystem({ apiName, dbName }) {
    if (syncState.cancelled) return;
    let savedPubDates = null;
    if (full) {
      savedPubDates = db.prepare(`SELECT package_name, version, published_at FROM malware WHERE ecosystem = ? AND published_at IS NOT NULL`).all(dbName);
      db.prepare(`DELETE FROM malware WHERE ecosystem = ?`).run(dbName);
    }

    // Add-pass: first sync (or full) pulls everything since the epoch; later syncs pull
    // only entries newer than our latest known blocked_at. (API is newest-first, `since`
    // inclusive, `until` ignored.)
    const latest = full ? null : db.prepare(`SELECT MAX(blocked_at) AS m FROM malware WHERE ecosystem = ?`).get(dbName)?.m;
    syncState.windowsTotal += 1;
    await malwarePageThrough(apiName, latest || MALWARE_EPOCH, (items) => insertItems(items, dbName));
    syncState.windowsDone += 1;

    // Reconcile removals (skipped implicitly on `full` since the add-pass already rebuilt the set).
    if (!syncState.cancelled) await reconcileMalwareRemovals(apiName, dbName);

    if (full && savedPubDates?.length) {
      const restoreStmt = db.prepare(`UPDATE malware SET published_at = ? WHERE ecosystem = ? AND package_name = ? AND version = ?`);
      db.transaction(() => { for (const row of savedPubDates) restoreStmt.run(row.published_at, dbName, row.package_name, row.version); })();
    }
  }

  try {
    // Ecosystems run sequentially — the blocklist API's pagination cursors proved
    // unreliable when several page-throughs ran concurrently (crossed/short reads).
    for (const eco of PLATFORM_ECOSYSTEMS) {
      if (syncState.cancelled) break;
      await syncOneEcosystem(eco);
    }
    db.prepare(`INSERT OR REPLACE INTO sync_meta (key, value) VALUES ('last_sync_at', ?)`).run(new Date().toISOString());
    if (!syncState.cancelled) malwareWarm = true; // mirror is now usable from local
    // Always fetch publish dates after a sync — the enrich pass only touches rows
    // with published_at IS NULL, so this is a no-op once everything is enriched.
    // Fire-and-forget; progress is exposed via /api/cgr-malware/enrich/status.
    // MAL publication dates are chained after it for the same reason: only the
    // advisories a sync newly introduced are fetched.
    if (!syncState.cancelled && !enrichState.running) {
      runMalwareEnrich()
        .then(() => malPubState.running ? null : runMalPublishedSync())
        .catch(err => console.error('[malware-sync] auto-enrich failed:', err.message));
    }
  } catch (err) {
    syncState.error = err.message;
    throw err;
  } finally {
    syncState.running = false;
    syncState.finishedAt = new Date().toISOString();
  }
}

// ── Scheduled sync ──────────────────────────────────────────────────────────
// Daily full resync at 03:00 (server-local time; set the TZ env var to control
// the zone). Disable with MALWARE_AUTOSYNC=off.
async function triggerScheduledSync({ full }) {
  const kind = full ? 'full' : 'delta';
  if (syncState.running) { console.log(`[scheduler] ${kind} sync skipped — a sync is already running`); return; }
  await ensurePlatformTokenFresh();
  if (!platformToken) { console.warn(`[scheduler] ${kind} sync skipped — no platform token (chainctl/OIDC or paste one)`); return; }
  try {
    console.log(`[scheduler] starting ${kind} sync`);
    await runMalwareSync({ token: platformToken, full }); // auto-enriches on success
    console.log(`[scheduler] ${kind} sync finished`);
  } catch (err) {
    console.error(`[scheduler] ${kind} sync failed:`, err.message);
  }
}

function scheduleMalwareJobs() {
  if ((process.env.MALWARE_AUTOSYNC || '').toLowerCase() === 'off') {
    console.log('[scheduler] auto-sync disabled (MALWARE_AUTOSYNC=off)');
    return;
  }
  // Daily full resync at 03:00 local time; reschedule after each run so it
  // survives DST shifts and doesn't drift.
  const scheduleDailyFull = () => {
    const now = new Date();
    const next = new Date(now);
    next.setHours(3, 0, 0, 0);
    if (next <= now) next.setDate(next.getDate() + 1);
    const delay = next - now;
    console.log(`[scheduler] next full resync at ${next.toString()} (in ${Math.round(delay / 60000)} min)`);
    setTimeout(async () => {
      await triggerScheduledSync({ full: true });
      await runVexSync(); // refresh the VEX mirror alongside the malware resync
      // Only the newly-backported vulnerabilities are looked up, so this is a
      // handful of requests on a normal day.
      await runVexSeveritySync().catch(err => console.error('[vex] severity sync failed:', err.message));
      scheduleDailyFull();
    }, delay);
  };
  scheduleDailyFull();
}
scheduleMalwareJobs();

const statsCache = new Map(); // key → { result, expiresAt }
const STATS_TTL = 30000; // 30 seconds

// ── Chainguard Libraries VEX (OpenVEX) feed ───────────────────────────────────
// Public feed: an index (all.json) listing per-package OpenVEX docs. Each doc
// carries `fixed` statements — a statement means Chainguard's build of that
// version (the purl carries the +cgr.N / -N.cgr.N build) backports a fix for the
// referenced vulnerability. Persisted to the `vex` table, refreshed daily with
// the malware mirror; a lookup while the table is cold falls back to a live
// per-package fetch (same as malware).
const VEX_BASE = 'https://libraries.cgr.dev/openvex/v1';
// Ecosystems the feed publishes. It started as pypi + maven and gained npm in
// August 2026, so this is one list rather than a condition repeated per call
// site — the next addition should only need this line and a UI chip.
const VEX_ECOSYSTEMS = ['pypi', 'maven', 'npm', 'golang'];
const VEX_INDEX_TTL_MS = 60 * 60 * 1000; // 1h — only used for the cold/live path
let vexIndexCache = { ids: null, fetchedAt: 0 }; // Set<string> of entry ids
let vexWarm = db.prepare(`SELECT COUNT(*) AS n FROM vex`).get().n > 0;
let vexSyncRunning = false;

async function vexIndex() {
  const now = Date.now();
  if (vexIndexCache.ids && now - vexIndexCache.fetchedAt < VEX_INDEX_TTL_MS) return vexIndexCache.ids;
  const res = await fetch(`${VEX_BASE}/all.json`);
  if (!res.ok) throw new Error(`index HTTP ${res.status}`);
  const data = await res.json();
  const ids = new Set((data.entries || []).map(e => e.id));
  vexIndexCache = { ids, fetchedAt: now };
  return ids;
}

async function fetchVexDoc(id) {
  try {
    const res = await fetch(`${VEX_BASE}/${id}`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return await res.json();
  } catch (err) {
    console.warn(`[vex] ${id} fetch failed:`, err.message);
    return null;
  }
}

// Strip the Chainguard build suffix to recover the upstream base version.
//   pypi:  3.13.5+cgr.1     → 3.13.5   (PEP 440 local segment)
//   maven: 1.4.197-0.cgr.3  → 1.4.197  (-<epoch>.cgr.<n>)
function vexBaseVersion(v) {
  return v
    .replace(/\+.*$/, '')            // pypi local segment
    .replace(/-\d+\.cgr\.\d+$/i, '') // maven -<epoch>.cgr.<n>
    .replace(/[-.]cgr\.\d+$/i, '');  // defensive: other cgr build forms
}

// Package name in the form the feed — and the `vex` table — uses: PEP 503 for
// pypi, `group/artifact` for maven, verbatim for npm and for golang module
// paths. null for any ecosystem the feed doesn't publish. Maven doc ids are `maven/<group>/<artifact>`, so the
// stored name keeps that slash even though coordinates are written
// `group:artifact`; callers may pass either separator.
// npm is deliberately not case-folded: the sync stores whatever the doc id says
// and only this function normalizes lookups, so folding here would desync the
// two for any package the registry let through with an uppercase letter.
function vexNormPkg(eco, pkg) {
  if (eco === 'pypi')  return pep503(pkg);
  if (eco === 'maven') return pkg.replace(':', '/');
  if (eco === 'npm')   return pkg;
  if (eco === 'golang') return pkg; // module path, verbatim
  return null;
}

function vexIdFor(eco, pkg) {
  const norm = vexNormPkg(eco, pkg);
  return norm ? `${eco}/${norm}.openvex.json` : null;
}

// id → package_name as stored in the DB. `pypi/aiohttp.openvex.json` → `aiohttp`;
// `maven/com.h2database/h2.openvex.json` → `com.h2database/h2`.
function vexPkgFromId(id) {
  return id.slice(id.indexOf('/') + 1).replace(/\.openvex\.json$/, '');
}

// Parse one OpenVEX doc into [{ fullVersion, baseVersion, vuln, fixedAt }].
function parseVexDoc(doc) {
  const fixes = [];
  for (const s of (doc.statements || [])) {
    if (s.status !== 'fixed') continue;
    const name = s.vulnerability?.name || null;
    const all = [name, ...(s.vulnerability?.aliases || [])].filter(Boolean);
    const vuln = {
      name,
      cve:  all.find(a => /^CVE-/i.test(a)) || null,
      ghsa: all.find(a => /^GHSA-/i.test(a)) || null,
      aliases: all,
    };
    const fixedAt = s.timestamp || s.last_updated || null;
    for (const p of (s.products || [])) {
      const purl = p.identifiers?.purl || '';
      const at = purl.lastIndexOf('@');
      if (at < 0) continue;
      const fullVersion = decodeURIComponent(purl.slice(at + 1));
      fixes.push({ fullVersion, baseVersion: vexBaseVersion(fullVersion), vuln, fixedAt });
    }
  }
  return fixes;
}

function dbVexFixes(eco, normPkg) {
  return db.prepare(`
    SELECT base_version, full_version, vuln_name, cve, ghsa, aliases_json
    FROM vex WHERE ecosystem = ? AND package_name = ?
  `).all(eco, normPkg).map(r => ({
    fullVersion: r.full_version,
    baseVersion: r.base_version,
    vuln: { name: r.vuln_name, cve: r.cve, ghsa: r.ghsa, aliases: JSON.parse(r.aliases_json || '[]') },
  }));
}

// Same rows for many packages at once, keyed by the normalized package name.
// Lets a whole lockfile be checked in one request instead of one per package.
function dbVexFixesBulk(eco, normNames) {
  const results = {};
  const CHUNK = 500;
  for (let i = 0; i < normNames.length; i += CHUNK) {
    const chunk = normNames.slice(i, i + CHUNK);
    const placeholders = chunk.map(() => '?').join(',');
    const rows = db.prepare(`
      SELECT package_name, base_version, full_version, vuln_name, cve, ghsa, aliases_json, fixed_at,
             ${VEX_SEV_ROW} AS severity, s.cvss_score, s.cvss_vector
      FROM vex ${VEX_SEV_JOIN} WHERE ecosystem = ? AND package_name IN (${placeholders})
    `).all(eco, ...chunk);
    for (const r of rows) {
      (results[r.package_name] ||= []).push({
        fullVersion: r.full_version,
        baseVersion: r.base_version,
        fixedAt: r.fixed_at,
        vuln: {
          name: r.vuln_name, cve: r.cve, ghsa: r.ghsa,
          aliases: JSON.parse(r.aliases_json || '[]'),
          severity: r.severity, cvssScore: r.cvss_score, cvssVector: r.cvss_vector,
        },
      });
    }
  }
  return results;
}

async function liveVexFixes(id) {
  const ids = await vexIndex();
  if (!ids.has(id)) return [];
  const doc = await fetchVexDoc(id);
  return doc ? parseVexDoc(doc) : [];
}

// Backported-fix statements for one package. Warm → read the DB; cold → live
// fetch so results are correct now, falling back to whatever's persisted.
async function vexFixesFor(eco, pkg) {
  const id = vexIdFor(eco, pkg);
  if (!id) return [];
  const normPkg = vexPkgFromId(id);
  if (vexWarm) return dbVexFixes(eco, normPkg);
  const live = await liveVexFixes(id).catch(() => null);
  return live || dbVexFixes(eco, normPkg);
}

// Full rebuild of the `vex` table from the feed. Cheap (~200 tiny docs); fetched
// with limited concurrency. Called on startup and in the daily resync.
async function runVexSync() {
  if (vexSyncRunning) return;
  vexSyncRunning = true;
  try {
    vexIndexCache = { ids: null, fetchedAt: 0 }; // force a fresh index for the rebuild
    const ids = await vexIndex();
    const entries = [...ids].filter(id => VEX_ECOSYSTEMS.some(e => id.startsWith(`${e}/`)));
    const rows = [];
    const CONC = 8;
    for (let i = 0; i < entries.length; i += CONC) {
      const batch = entries.slice(i, i + CONC);
      const docs = await Promise.all(batch.map(fetchVexDoc));
      batch.forEach((id, j) => {
        if (!docs[j]) return;
        const eco = id.slice(0, id.indexOf('/'));
        const pkg = vexPkgFromId(id);
        for (const f of parseVexDoc(docs[j])) rows.push({ eco, pkg, f });
      });
    }
    const now = new Date().toISOString();
    db.transaction(() => {
      db.prepare(`DELETE FROM vex`).run();
      const ins = db.prepare(`
        INSERT OR REPLACE INTO vex
          (ecosystem, package_name, base_version, full_version, vuln_name, cve, ghsa, aliases_json, fixed_at, synced_at)
        VALUES (?,?,?,?,?,?,?,?,?,?)
      `);
      for (const { eco, pkg, f } of rows) {
        ins.run(eco, pkg, f.baseVersion, f.fullVersion, f.vuln.name, f.vuln.cve, f.vuln.ghsa, JSON.stringify(f.vuln.aliases || []), f.fixedAt, now);
      }
    })();
    db.prepare(`INSERT OR REPLACE INTO sync_meta (key, value) VALUES ('vex_last_sync_at', ?)`).run(now);
    vexWarm = true;
    console.log(`[vex] synced ${rows.length} fix statements across ${entries.length} packages`);
  } catch (err) {
    console.error('[vex] sync failed:', err.message);
  } finally {
    vexSyncRunning = false;
  }
}

// ── CVE severity enrichment (OSV) ─────────────────────────────────────────────
// The OpenVEX feed carries vulnerability ids but no severity, so each distinct
// id is resolved against OSV. GHSA records are asked first: GitHub publishes a
// pre-computed band that covers ~98% of the feed, including every advisory whose
// only CVSS vector is v4 (v4 base scoring needs a 270-entry MacroVector table we
// don't want to carry). The CVE record's v3 vector is the fallback, which takes
// coverage to 100%.
const OSV_API_BASE = 'https://api.osv.dev/v1/vulns';
const vexSevState = { running: false, done: 0, total: 0, failed: 0, error: null, startedAt: null, finishedAt: null };

function bandFromScore(score) {
  if (score == null) return 'UNKNOWN';
  if (score >= 9.0) return 'CRITICAL';
  if (score >= 7.0) return 'HIGH';
  if (score >= 4.0) return 'MEDIUM';
  if (score > 0)    return 'LOW';
  return 'NEGLIGIBLE';
}

// CVSS v3.x base score. PR is scope-dependent, hence the two tables.
const CVSS3_W = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  PR_U: { N: 0.85, L: 0.62, H: 0.27 },
  PR_C: { N: 0.85, L: 0.68, H: 0.50 },
  // v3 grades impact H/L/N — the M of CVSS v2 is not a valid value here.
  CIA: { H: 0.56, L: 0.22, N: 0 },
};

// Round up to one decimal using the spec's integer arithmetic — plain
// Math.ceil(x * 10) / 10 misrounds scores that land on a tenth in binary float.
function cvssRoundUp(x) {
  const i = Math.round(x * 100000);
  return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10;
}

function cvss3BaseScore(vector) {
  if (!/^CVSS:3\.\d\//.test(vector || '')) return null;
  const m = {};
  for (const part of vector.split('/').slice(1)) {
    const [k, v] = part.split(':');
    if (k && v) m[k] = v;
  }
  const scopeChanged = m.S === 'C';
  const av = CVSS3_W.AV[m.AV], ac = CVSS3_W.AC[m.AC], ui = CVSS3_W.UI[m.UI];
  const pr = (scopeChanged ? CVSS3_W.PR_C : CVSS3_W.PR_U)[m.PR];
  const c = CVSS3_W.CIA[m.C], i = CVSS3_W.CIA[m.I], a = CVSS3_W.CIA[m.A];
  if ([av, ac, ui, pr, c, i, a].some(v => v === undefined)) return null;

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = scopeChanged
    ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
    : 6.42 * iss;
  // C:N/I:N/A:N scores 0.0 under the spec, but in a published advisory it means
  // the CNA left the vector as a placeholder — report "unscored" rather than a
  // 0.0 that would sit absurdly beside a HIGH band (e.g. CVE-2024-47874).
  if (impact <= 0) return null;
  const exploitability = 8.22 * av * ac * pr * ui;
  const raw = scopeChanged
    ? Math.min(1.08 * (impact + exploitability), 10)
    : Math.min(impact + exploitability, 10);
  return cvssRoundUp(raw);
}

async function fetchOsvVuln(id) {
  const res = await fetch(`${OSV_API_BASE}/${encodeURIComponent(id)}`);
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

// First CVSS vector on a record, preferring v3 (which we can score) over v4.
function pickCvssVector(doc) {
  const list = doc?.severity || [];
  return (list.find(s => s.type === 'CVSS_V3') || list.find(s => s.score))?.score || null;
}

// Resolve one vulnerability to { severity, cvss_score, cvss_vector, source }.
async function resolveSeverity(id, ghsa) {
  if (ghsa) {
    const doc = await fetchOsvVuln(ghsa);
    const band = doc?.database_specific?.severity;
    if (band) {
      const vector = pickCvssVector(doc);
      return { severity: normSeverityBand(band), cvss_score: cvss3BaseScore(vector), cvss_vector: vector, source: 'ghsa' };
    }
  }
  // No GHSA band — fall back to the primary id's own record and score its vector.
  const doc = await fetchOsvVuln(id);
  if (!doc) return null;
  const vector = pickCvssVector(doc);
  const score = cvss3BaseScore(vector);
  // A v4-only vector leaves us no score; record the vector so the gap is visible.
  return { severity: bandFromScore(score), cvss_score: score, cvss_vector: vector, source: 'cve' };
}

async function runVexSeveritySync() {
  if (vexSevState.running) throw new Error('Severity enrichment already in progress');
  vexSevState.running = true;
  vexSevState.done = 0;
  vexSevState.total = 0;
  vexSevState.failed = 0;
  vexSevState.error = null;
  vexSevState.startedAt = new Date().toISOString();
  vexSevState.finishedAt = null;

  try {
    // The work queue is a query, so the pass is resumable and idempotent: after
    // the first fill it returns only newly-backported vulnerabilities.
    const pending = db.prepare(`
      SELECT v.id AS id, v.ghsa AS ghsa FROM (
        SELECT COALESCE(NULLIF(cve, ''), ghsa) AS id, MAX(ghsa) AS ghsa
        FROM vex
        WHERE COALESCE(NULLIF(cve, ''), ghsa) IS NOT NULL
        GROUP BY 1
      ) v
      LEFT JOIN cve_severity s ON s.vuln_id = v.id
      WHERE s.vuln_id IS NULL
    `).all();
    vexSevState.total = pending.length;
    if (!pending.length) return;

    const ins = db.prepare(`
      INSERT OR REPLACE INTO cve_severity (vuln_id, severity, cvss_score, cvss_vector, source, fetched_at)
      VALUES (?, ?, ?, ?, ?, ?)
    `);
    const CONC = 8;
    const FETCH_TIMEOUT = 8000;
    const withTimeout = (p) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), FETCH_TIMEOUT))]);

    for (let i = 0; i < pending.length; i += CONC) {
      const batch = pending.slice(i, i + CONC);
      const settled = await Promise.all(batch.map(async ({ id, ghsa }) => {
        try {
          // null = OSV has no record for either id; the sentinels keep the row
          // out of the queue so it isn't refetched on every sync.
          return { id, row: await withTimeout(resolveSeverity(id, ghsa)) || { severity: 'NOT_FOUND', cvss_score: null, cvss_vector: null, source: null } };
        } catch {
          vexSevState.failed++;
          return { id, row: { severity: 'ERROR', cvss_score: null, cvss_vector: null, source: null } };
        }
      }));
      const now = new Date().toISOString();
      db.transaction(() => {
        for (const { id, row } of settled) {
          ins.run(id, row.severity, row.cvss_score, row.cvss_vector, row.source, now);
          vexSevState.done++;
        }
      })();
      await new Promise(r => setTimeout(r, 0));
    }
    console.log(`[vex] severity resolved for ${vexSevState.done} vulnerabilities (${vexSevState.failed} failed)`);
  } catch (err) {
    vexSevState.error = err.message;
    throw err;
  } finally {
    vexSevState.running = false;
    vexSevState.finishedAt = new Date().toISOString();
  }
}

// Warm the VEX mirror on startup (cheap; no platform token needed). Gated on the
// same flag as the malware auto-sync so both background refreshes disable together.
// Severity enrichment is chained after it so a failed OSV lookup can't hold up
// the mirror itself.
if ((process.env.MALWARE_AUTOSYNC || '').toLowerCase() !== 'off') {
  runVexSync()
    .then(() => runVexSeveritySync())
    .catch(err => console.error('[vex] startup sync failed:', err.message));
}

// ── Attestations ────────────────────────────────────────────────────────────
// Shared by the npm route (Sigstore bundles from the npm attestations API) and
// the PyPI route (PEP 740 envelopes). The two formats nest the same pieces at
// different paths, so the callers dig out cert/payload/signature and these
// helpers do the verification and the source-commit extraction.

// The signature covers the DSSE PAE encoding of the payload, not the payload
// itself, and the signing certificate must chain from Sigstore. Returns the
// signer identity from the certificate's SAN once both hold.
function verifySigstoreDsse(certB64, payloadB64, sigB64, payloadType) {
  try {
    if (!certB64 || !payloadB64 || !sigB64 || !payloadType) return { verified: false, identity: null };
    const certDer = Buffer.from(certB64, 'base64');
    const pemCert = '-----BEGIN CERTIFICATE-----\n' + certDer.toString('base64').match(/.{1,64}/g).join('\n') + '\n-----END CERTIFICATE-----\n';
    const pubKey = createPublicKey({ key: pemCert, format: 'pem' });
    const x509 = new X509Certificate(certDer);
    const payloadBuf = Buffer.from(payloadB64, 'base64');
    const pae = Buffer.concat([
      Buffer.from(`DSSEv1 ${payloadType.length} ${payloadType} ${payloadBuf.length} `),
      payloadBuf,
    ]);
    if (!cryptoVerify('SHA256', pae, pubKey, Buffer.from(sigB64, 'base64'))) return { verified: false, identity: null };
    if (!x509.issuer?.includes('sigstore')) return { verified: false, identity: null };
    const uriMatch = (x509.subjectAltName || '').match(/URI:([^\s,]+)/);
    return { verified: true, identity: uriMatch ? uriMatch[1] : null };
  } catch {
    return { verified: false, identity: null };
  }
}

function extractCommitFromPayload(payload, predicateType) {
  let commit = null, uri = null;
  if (predicateType === 'https://slsa.dev/provenance/v1') {
    const deps = payload.predicate?.buildDefinition?.resolvedDependencies ?? [];
    for (const dep of deps) {
      if (dep?.digest?.gitCommit && dep?.uri) { commit = dep.digest.gitCommit; uri = dep.uri; break; }
    }
  } else if (predicateType === 'https://slsa.dev/provenance/v0.2') {
    const src = payload.predicate?.invocation?.configSource ?? payload.predicate?.materials?.[0];
    commit = src?.digest?.sha1 ?? src?.digest?.gitCommit ?? null;
    uri = src?.uri ?? null;
  }
  if (!commit || !uri) return { commitUrl: null, shortSha: null };
  let repoUrl = null;
  const purlMatch = uri.match(/^pkg:github\/([^@]+)/);
  if (purlMatch) {
    repoUrl = `https://github.com/${purlMatch[1]}`;
  } else {
    const candidate = uri.replace(/^git\+/, '').replace(/@.*$/, '');
    if (/^https:\/\/(github|gitlab|bitbucket)\.com\//.test(candidate)) repoUrl = candidate;
  }
  return repoUrl
    ? { commitUrl: `${repoUrl}/commit/${commit}`, shortSha: commit.slice(0, 7) }
    : { commitUrl: null, shortSha: null };
}

// PEP 740 provenance: one or more attestation bundles, each with a publisher
// and DSSE-style envelopes whose payload type is fixed at in-toto. Chainguard
// signs a full SLSA v1 provenance (so there is a source commit and a real
// build time); pypi.org's own publish attestation has a null predicate and
// only identifies the publishing workflow.
function processPep740(data) {
  for (const bundle of (data?.attestation_bundles || [])) {
    for (const att of (bundle.attestations || [])) {
      let statement;
      try { statement = JSON.parse(Buffer.from(att.envelope.statement, 'base64').toString()); } catch { continue; }
      const { verified, identity } = verifySigstoreDsse(
        att.verification_material?.certificate, att.envelope.statement, att.envelope.signature,
        'application/vnd.in-toto+json',
      );
      const { commitUrl, shortSha } = extractCommitFromPayload(statement, statement.predicateType);
      const meta = statement.predicate?.runDetails?.metadata || {};
      return {
        hasAttestation: true,
        verified,
        commitUrl,
        shortSha,
        identity,
        tlogIndex: verified ? (att.verification_material?.transparency_entries?.[0]?.logIndex ?? null) : null,
        predicateType: statement.predicateType || null,
        buildStartedOn: meta.startedOn || null,
        buildFinishedOn: meta.finishedOn || null,
        publisherRepo: bundle.publisher?.repository || null,
        publisherWorkflow: bundle.publisher?.workflow || null,
      };
    }
  }
  return { hasAttestation: false };
}

const server = Bun.serve({
  port: Number(process.env.PORT) || 3000,
  idleTimeout: 60,
  async fetch(req, srv) {
    const url = new URL(req.url);

    if (url.pathname === '/') {
      return new Response(Bun.file(htmlPath), { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
    }

    // Download a consistent copy of the SQLite cache. VACUUM INTO writes a
    // snapshot that excludes in-flight WAL writes; it is reused for five
    // minutes so repeated downloads don't each rewrite ~300 MB.
    if (url.pathname === '/api/malware.db') {
      const snap = `${DB_PATH}.snapshot`;
      const f = Bun.file(snap);
      if (!(await f.exists()) || Date.now() - f.lastModified > 5 * 60 * 1000) {
        const tmp = `${snap}.tmp`;
        await unlink(tmp).catch(() => {});
        db.prepare('VACUUM INTO ?').run(tmp);
        await rename(tmp, snap);
      }
      return new Response(Bun.file(snap), { headers: {
        'Content-Type': 'application/vnd.sqlite3',
        'Content-Disposition': 'attachment; filename="malware.db"',
      } });
    }

    // Readiness / warmup probe. 200 once the mirror is warm (usable from local),
    // 503 while the first fill is still in progress; reports percent/ETA.
    if (url.pathname === '/readyz') {
      const total = db.prepare(`SELECT COUNT(*) AS n FROM malware`).get().n;
      const expected = syncState.expectedTotal || 0;
      const percent = malwareWarm ? 100 : (expected ? Math.min(99, Math.round(syncState.fetched / expected * 100)) : 0);
      let etaSeconds = null;
      if (!malwareWarm && syncState.running && expected && syncState.startedAt) {
        const elapsed = (Date.now() - Date.parse(syncState.startedAt)) / 1000;
        const rate = syncState.fetched / Math.max(1, elapsed); // rows/sec
        if (rate > 0) etaSeconds = Math.round((expected - syncState.fetched) / rate);
      }
      const body = { warm: malwareWarm, syncing: syncState.running, fetched: syncState.fetched, expectedTotal: expected || null, percent, etaSeconds, total };
      return new Response(JSON.stringify(body), { status: malwareWarm ? 200 : 503, headers: { 'Content-Type': 'application/json' } });
    }

    // npm / JS proxy
    if (url.pathname.startsWith('/api/cgr/')) {
      const pkg = url.pathname.slice('/api/cgr/'.length);
      const upstream = `https://libraries.cgr.dev/javascript/${pkg}`;
      const headers = await cgrHeaders(req);
      try {
        const res = await fetch(upstream, { headers });
        const body = await res.text();
        return new Response(body, { status: res.status, headers: { 'Content-Type': 'application/json' } });
      } catch (err) {
        return new Response(JSON.stringify({ error: err.message }), { status: 502, headers: { 'Content-Type': 'application/json' } });
      }
    }

    // CGR authenticated download proxy (streams tarball back as attachment)
    if (url.pathname.startsWith('/api/cgr-download/')) {
      const path = url.pathname.slice('/api/cgr-download/'.length);
      const upstream = `https://libraries.cgr.dev/${path}`;
      const headers = await cgrHeaders(req);
      try {
        const res = await fetch(upstream, { headers });
        const filename = path.split('/').pop() || 'download';
        const respHeaders = {
          'Content-Type': res.headers.get('content-type') || 'application/octet-stream',
          'Content-Disposition': `attachment; filename="${filename}"`,
        };
        const len = res.headers.get('content-length');
        if (len) respHeaders['Content-Length'] = len;
        return new Response(res.body, { status: res.status, headers: respHeaders });
      } catch (err) {
        return new Response(JSON.stringify({ error: err.message }), { status: 502, headers: { 'Content-Type': 'application/json' } });
      }
    }

    // CGR npm attestations proxy
    if (url.pathname.startsWith('/api/cgr-attestations/')) {
      const path = url.pathname.slice('/api/cgr-attestations/'.length);
      const upstream = `https://libraries.cgr.dev/javascript/-/npm/v1/attestations/${path}`;
      const headers = await cgrHeaders(req);
      try {
        const res = await fetch(upstream, { headers });
        const body = await res.text();
        return new Response(body, { status: res.status, headers: { 'Content-Type': 'application/json' } });
      } catch (err) {
        return new Response(JSON.stringify({ error: err.message }), { status: 502, headers: { 'Content-Type': 'application/json' } });
      }
    }

    // npm attestation verification (fetch + cryptographic verify via sigstore)
    if (url.pathname === '/api/verify-attestation') {
      const pkg = url.searchParams.get('pkg');
      const version = url.searchParams.get('version');
      if (!pkg || !version) return new Response('Missing pkg or version', { status: 400 });
      const cgrAuthHeaders = await cgrHeaders(req);
      const pkgVer = `${pkg}@${version}`;

      async function processAttestations(data) {
        if (!data?.attestations?.length) return { hasAttestation: false };
        const SLSA_TYPES = new Set(['https://slsa.dev/provenance/v1', 'https://slsa.dev/provenance/v0.2']);
        for (const att of data.attestations) {
          if (!SLSA_TYPES.has(att.predicateType)) continue;

          let commitUrl = null, shortSha = null;
          try {
            const payload = JSON.parse(Buffer.from(att.bundle.dsseEnvelope.payload, 'base64').toString());
            ({ commitUrl, shortSha } = extractCommitFromPayload(payload, att.predicateType));
          } catch {}

          const dsse = att.bundle.dsseEnvelope;
          const certBytes = att.bundle.verificationMaterial?.certificate?.rawBytes
            ?? att.bundle.verificationMaterial?.x509CertificateChain?.certificates?.[0]?.rawBytes;
          const { verified, identity } = verifySigstoreDsse(certBytes, dsse?.payload, dsse?.signatures?.[0]?.sig, dsse?.payloadType);
          const tlogIndex = verified ? (att.bundle.verificationMaterial?.tlogEntries?.[0]?.logIndex ?? null) : null;

          return { hasAttestation: true, verified, commitUrl, shortSha, identity, tlogIndex };
        }
        // No SLSA attestation found — only show badge if non-npm-publish types exist
        const NPM_PUBLISH = 'https://github.com/npm/attestation/tree/main/specs/publish/v0.1';
        return data.attestations.some(att => att.predicateType !== NPM_PUBLISH)
          ? { hasAttestation: true, verified: false, commitUrl: null, shortSha: null, identity: null }
          : { hasAttestation: false };
      }

      try {
        const [npmRes, cgrRes] = await Promise.allSettled([
          fetch(`https://registry.npmjs.org/-/npm/v1/attestations/${pkgVer}`).then(r => r.ok ? r.json() : null).catch(() => null),
          fetch(`https://libraries.cgr.dev/javascript/-/npm/v1/attestations/${pkgVer}`, { headers: cgrAuthHeaders }).then(r => r.ok ? r.json() : null).catch(() => null),
        ]);
        const [npmResult, cgrResult] = await Promise.all([
          processAttestations(npmRes.status === 'fulfilled' ? npmRes.value : null),
          processAttestations(cgrRes.status === 'fulfilled' ? cgrRes.value : null),
        ]);
        return new Response(JSON.stringify({ npm: npmResult, cgr: cgrResult }), { headers: { 'Content-Type': 'application/json' } });
      } catch (err) {
        return new Response(JSON.stringify({ error: err.message }), { status: 502, headers: { 'Content-Type': 'application/json' } });
      }
    }

    // PEP 740 attestation verification for one Python distribution file.
    // Chainguard links a provenance URL per built file from its simple index
    // (`data-provenance`) — only built-from-source files have one — so the
    // caller passes that URL through rather than having it reconstructed here.
    // pypi.org serves the upstream equivalent under /integrity/ by filename.
    if (url.pathname === '/api/verify-pypi-attestation') {
      const pkg = url.searchParams.get('pkg');
      const version = url.searchParams.get('version');
      const cgrProv = url.searchParams.get('cgrProv');
      const pypiFile = url.searchParams.get('pypiFile');
      if (!pkg || !version) return new Response('Missing pkg or version', { status: 400 });
      const cgrAuthHeaders = await cgrHeaders(req);
      const getJson = (u, headers) => fetch(u, { headers }).then(r => r.ok ? r.json() : null).catch(() => null);

      try {
        const pypiUrl = pypiFile
          ? `https://pypi.org/integrity/${encodeURIComponent(pep503(pkg))}/${encodeURIComponent(version)}/${encodeURIComponent(pypiFile)}/provenance`
          : null;
        // Only Chainguard's own registry is fetchable through this route; the
        // URL arrives from the client, so it can't be an open proxy.
        const cgrUrl = cgrProv && cgrProv.startsWith('https://libraries.cgr.dev/') ? cgrProv : null;
        const [pypiRes, cgrRes] = await Promise.all([
          pypiUrl ? getJson(pypiUrl) : null,
          cgrUrl ? getJson(cgrUrl, cgrAuthHeaders) : null,
        ]);
        return new Response(JSON.stringify({ pypi: processPep740(pypiRes), cgr: processPep740(cgrRes) }), { headers: { 'Content-Type': 'application/json' } });
      } catch (err) {
        return new Response(JSON.stringify({ error: err.message }), { status: 502, headers: { 'Content-Type': 'application/json' } });
      }
    }

    // Maven metadata
    if (url.pathname === '/api/maven-metadata') {
      const group = url.searchParams.get('group');
      const artifact = url.searchParams.get('artifact');
      if (!group || !artifact) return new Response('Missing group or artifact', { status: 400 });
      const groupPath = group.replace(/\./g, '/');
      const upstream = `https://repo1.maven.org/maven2/${groupPath}/${artifact}/maven-metadata.xml`;
      try {
        const res = await fetch(upstream, { headers: { 'User-Agent': 'maven-browser/1.0', 'Accept': 'application/xml, */*' } });
        const body = await res.text();
        return new Response(body, { status: res.status, headers: { 'Content-Type': 'application/xml' } });
      } catch (err) {
        return new Response(JSON.stringify({ error: err.message }), { status: 502, headers: { 'Content-Type': 'application/json' } });
      }
    }

    // Maven timestamps (search.maven.org Solr)
    if (url.pathname === '/api/maven-timestamps') {
      const group = url.searchParams.get('group');
      const artifact = url.searchParams.get('artifact');
      const start = parseInt(url.searchParams.get('start') || '0', 10);
      if (!group || !artifact) return new Response('Missing group or artifact', { status: 400 });
      const q = encodeURIComponent(`g:${group} AND a:${artifact}`);
      const upstream = `https://search.maven.org/solrsearch/select?q=${q}&core=gav&rows=200&start=${start}&sort=timestamp+desc&wt=json`;
      try {
        const res = await fetch(upstream);
        const body = await res.text();
        return new Response(body, { status: res.status, headers: { 'Content-Type': 'application/json' } });
      } catch (err) {
        return new Response(JSON.stringify({ error: err.message }), { status: 502, headers: { 'Content-Type': 'application/json' } });
      }
    }

    // Maven fallback dates via HEAD on POM files
    if (url.pathname === '/api/maven-dates' && req.method === 'POST') {
      const { group, artifact, versions } = await req.json();
      if (!group || !artifact || !Array.isArray(versions)) return new Response('Bad request', { status: 400 });
      const groupPath = group.replace(/\./g, '/');
      // Central first; Google's Android repo second, since androidx / com.google.android
      // coordinates (common in a GAR export) never reach Central.
      const REPOS = ['https://repo1.maven.org/maven2', 'https://dl.google.com/dl/android/maven2'];
      const results = await Promise.all(
        versions.map(async v => {
          for (const base of REPOS) {
            const pomUrl = `${base}/${groupPath}/${artifact}/${v}/${artifact}-${v}.pom`;
            try {
              const res = await fetch(pomUrl, { method: 'HEAD', headers: { 'User-Agent': 'maven-browser/1.0' } });
              const lastModified = res.ok && res.headers.get('last-modified');
              if (lastModified) return [v, new Date(lastModified).getTime()];
            } catch { /* try the next repo */ }
          }
          return [v, null];
        })
      );
      return new Response(JSON.stringify(Object.fromEntries(results)), { headers: { 'Content-Type': 'application/json' } });
    }

    // Maven / Java CGR proxy
    if (url.pathname === '/api/cgr-java') {
      const group = url.searchParams.get('group');
      const artifact = url.searchParams.get('artifact');
      const repo = url.searchParams.get('repo') || 'java';
      if (!group || !artifact) return new Response('Missing group or artifact', { status: 400 });
      const groupPath = group.replace(/\./g, '/');
      const upstream = `https://libraries.cgr.dev/${repo}/${groupPath}/${artifact}/maven-metadata.xml`;
      const headers = await cgrHeaders(req);
      try {
        const res = await fetch(upstream, { headers });
        const body = await res.text();
        return new Response(body, { status: res.status, headers: { 'Content-Type': 'application/xml' } });
      } catch (err) {
        return new Response(JSON.stringify({ error: err.message }), { status: 502, headers: { 'Content-Type': 'application/json' } });
      }
    }

    // Maven built-from-source versions via the Libraries catalog (console-api).
    // This is the authoritative source of what Chainguard actually builds from
    // source; the /java/ and /java-upstream/ maven-metadata.xml are a merged
    // serving view and cannot distinguish built vs proxied. Uses the platform
    // token (audience console-api.enforce.dev) — same one malware sync uses.
    if (url.pathname === '/api/cgr-java-catalog') {
      const group = url.searchParams.get('group');
      const artifact = url.searchParams.get('artifact');
      if (!group || !artifact) return new Response('Missing group or artifact', { status: 400 });
      if (!platformToken) {
        return new Response(JSON.stringify({ versions: [], authRequired: true }), { headers: { 'Content-Type': 'application/json' } });
      }
      try {
        const items = await librariesCatalogVersions(`maven:${group}:${artifact}`);
        return new Response(JSON.stringify({ versions: items.map(it => it.version) }), { headers: { 'Content-Type': 'application/json' } });
      } catch (err) {
        return new Response(JSON.stringify({ versions: [], error: err.message }), { status: 502, headers: { 'Content-Type': 'application/json' } });
      }
    }

    // Per-version Chainguard build dates for a Python package, from the same
    // catalog. Only the two timestamps are passed through: the raw response is
    // ~7x larger and the browser needs nothing else from it.
    if (url.pathname === '/api/cgr-python-catalog') {
      const pkg = url.searchParams.get('package');
      if (!pkg) return new Response('Missing package', { status: 400 });
      if (!platformToken) {
        return new Response(JSON.stringify({ versions: {}, authRequired: true }), { headers: { 'Content-Type': 'application/json' } });
      }
      try {
        const items = await librariesCatalogVersions(`pypi:${pep503(pkg)}`);
        const versions = {};
        for (const it of items) versions[it.version] = { builtAt: it.createdAt || null, updatedAt: it.updatedAt || null };
        return new Response(JSON.stringify({ versions }), { headers: { 'Content-Type': 'application/json' } });
      } catch (err) {
        return new Response(JSON.stringify({ versions: {}, error: err.message }), { status: 502, headers: { 'Content-Type': 'application/json' } });
      }
    }

    // PyPI / Python CGR proxy — PEP 503 simple index
    if (url.pathname.startsWith('/api/cgr-python/')) {
      const path = url.pathname.slice('/api/cgr-python/'.length);
      const upstream = `https://libraries.cgr.dev/python/${path}`;
      const headers = await cgrHeaders(req);
      try {
        const res = await fetch(upstream, { headers });
        const body = await res.text();
        const ct = res.headers.get('content-type') || 'text/html';
        return new Response(body, { status: res.status, headers: { 'Content-Type': ct } });
      } catch (err) {
        return new Response(JSON.stringify({ error: err.message }), { status: 502, headers: { 'Content-Type': 'application/json' } });
      }
    }

    // NuGet / .NET CGR proxy. libraries.cgr.dev/dotnet is one merged feed
    // (built from source + upstream fallback), like /java/, so this lists every
    // version Chainguard serves; the catalog route below says which were built.
    // The flat-container base comes from the v3 service index rather than being
    // hard-coded, as NuGet clients do. Returns { versions, base } with the
    // upstream status passed through so the UI can tell 401 from 404.
    if (url.pathname === '/api/cgr-nuget') {
      const pkg = (url.searchParams.get('package') || '').trim().toLowerCase();
      if (!pkg) return new Response('Missing package', { status: 400 });
      const headers = await cgrHeaders(req);
      const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
      try {
        const base = await nugetPackageBase(headers);
        if (base.status) return json({ error: `service index HTTP ${base.status}` }, base.status);
        const res = await fetch(`${base.url}${encodeURIComponent(pkg)}/index.json`, { headers });
        if (res.status === 404) return json({ versions: [], base: base.url }, 404);
        if (!res.ok) return json({ error: `HTTP ${res.status}` }, res.status);
        const data = await res.json();
        return json({ versions: data.versions || [], base: base.url });
      } catch (err) {
        return json({ error: err.message }, 502);
      }
    }

    // NuGet built-from-source versions via the Libraries catalog, as for Maven.
    if (url.pathname === '/api/cgr-nuget-catalog') {
      const pkg = (url.searchParams.get('package') || '').trim();
      if (!pkg) return new Response('Missing package', { status: 400 });
      if (!platformToken) {
        return new Response(JSON.stringify({ versions: [], authRequired: true }), { headers: { 'Content-Type': 'application/json' } });
      }
      try {
        const items = await librariesCatalogVersions(`nuget:${pkg.toLowerCase()}`);
        return new Response(JSON.stringify({ versions: items.map(it => it.version) }), { headers: { 'Content-Type': 'application/json' } });
      } catch (err) {
        return new Response(JSON.stringify({ versions: [], error: err.message }), { status: 502, headers: { 'Content-Type': 'application/json' } });
      }
    }

    // Chainguard Libraries VEX — backported-fix statements for one package.
    if (url.pathname === '/api/cgr-vex') {
      const eco = url.searchParams.get('eco') || '';
      const pkg = url.searchParams.get('package') || '';
      if (!pkg) return new Response(JSON.stringify({ fixes: [] }), { headers: { 'Content-Type': 'application/json' } });
      const fixes = await vexFixesFor(eco, pkg);
      return new Response(JSON.stringify({ eco, package: pkg, fixes }), { headers: { 'Content-Type': 'application/json' } });
    }

    // Bulk backported-fix lookup for a list of package names (Dependency Scan
    // tab). Results come back keyed by the names the caller sent, so nothing
    // has to reproduce the feed's normalization client-side. `covered` is false
    // for any ecosystem the feed doesn't publish.
    if (url.pathname === '/api/cgr-vex/bulk-check' && req.method === 'POST') {
      const body = await req.json().catch(() => ({}));
      const eco = VEX_ECOSYSTEMS.includes(body.ecosystem) ? body.ecosystem : null;
      const json = (o) => new Response(JSON.stringify(o), { headers: { 'Content-Type': 'application/json' } });
      if (!eco) return json({ ecosystem: body.ecosystem || null, covered: false, warm: vexWarm, results: {} });
      // The whole feed is a ~500-doc rebuild, so warming the mirror beats a
      // live per-package fetch across a lockfile of hundreds of names.
      if (!vexWarm) await runVexSync().catch(() => {});
      // Several requested names can normalize to one stored name (PyPI casing,
      // maven's `:` vs `/`), so keep every spelling that asked for it.
      const asked = new Map(); // normalized → [name as sent]
      for (const n of (Array.isArray(body.packages) ? body.packages : [])) {
        if (typeof n !== 'string' || !n) continue;
        const key = vexNormPkg(eco, n);
        if (key) (asked.get(key) || asked.set(key, []).get(key)).push(n);
      }
      const byNorm = dbVexFixesBulk(eco, [...asked.keys()]);
      const results = {};
      for (const [key, names] of asked) {
        if (byNorm[key]) for (const n of names) results[n] = byNorm[key];
      }
      return json({ ecosystem: eco, covered: true, warm: vexWarm, results });
    }

    // Browse all backported fixes, newest first. Free-text `q` matches package
    // name or any vulnerability id (CVE / GHSA / CGA). One row per fix statement
    // (package × vulnerability × date), with its build versions aggregated.
    if (url.pathname === '/api/cgr-vex/browse') {
      const eco    = url.searchParams.get('eco') || '';
      const q      = url.searchParams.get('q')   || '';
      // `bucket` narrows to one month ('YYYY-MM') or one day ('YYYY-MM-DD'),
      // matching a histogram drill-down.
      const bucket = url.searchParams.get('bucket') || '';
      const sevRaw = url.searchParams.get('sev') || '';
      const sortBySev = url.searchParams.get('sort') === 'severity';
      const limit  = Math.min(parseInt(url.searchParams.get('limit')  || '100', 10) || 100, 500);
      const offset = parseInt(url.searchParams.get('offset') || '0', 10) || 0;

      const where = [], args = [];
      if (eco) { where.push('ecosystem = ?'); args.push(eco); }
      if (/^\d{4}-\d{2}(-\d{2})?$/.test(bucket)) { where.push('substr(fixed_at, 1, ?) = ?'); args.push(bucket.length, bucket); }
      if (q) {
        where.push('(package_name LIKE ? OR cve LIKE ? OR ghsa LIKE ? OR vuln_name LIKE ? OR aliases_json LIKE ?)');
        const like = `%${q}%`;
        args.push(like, like, like, like, like);
      }
      // The headline and the severity chips describe the ecosystem/search/bucket
      // selection, not the band filter — a band has to keep showing its siblings
      // to stay clickable — so snapshot the filters before the band goes on.
      const summary = vexBrowseSummary(where, args);
      // An unenriched or sentinel id reads as UNKNOWN here, matching how the
      // status endpoint buckets it — so a band filter never hides rows.
      if (isSeverityBand(sevRaw)) { where.push(`${VEX_SEV_ROW} = ?`); args.push(normSeverityBand(sevRaw)); }
      const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';

      const total = db.prepare(`
        SELECT COUNT(*) AS n FROM (
          SELECT 1 FROM vex ${VEX_SEV_JOIN} ${whereSql} GROUP BY ecosystem, package_name, vuln_name, fixed_at
        )
      `).get(...args).n;
      // Worst-first, then by score within a band; ties fall back to the default
      // date ordering so paging stays stable.
      const orderSql = sortBySev
        ? `ORDER BY CASE ${VEX_SEV_AGG} ${SEVERITY_BANDS.map((b, i) => `WHEN '${b}' THEN ${i}`).join(' ')} ELSE ${SEVERITY_BANDS.length} END,
           MAX(s.cvss_score) IS NULL, MAX(s.cvss_score) DESC, fixed_at IS NULL, fixed_at DESC, package_name ASC`
        : `ORDER BY fixed_at IS NULL, fixed_at DESC, package_name ASC`;
      const rows = db.prepare(`
        SELECT ecosystem, package_name, vuln_name,
               MAX(cve) AS cve, MAX(ghsa) AS ghsa, MAX(aliases_json) AS aliases_json,
               fixed_at,
               ${VEX_SEV_AGG} AS severity,
               MAX(s.cvss_score) AS cvss_score, MAX(s.cvss_vector) AS cvss_vector, MAX(s.source) AS sev_source,
               GROUP_CONCAT(DISTINCT base_version) AS base_versions,
               GROUP_CONCAT(DISTINCT full_version) AS full_versions
        FROM vex ${VEX_SEV_JOIN} ${whereSql}
        GROUP BY ecosystem, package_name, vuln_name, fixed_at
        ${orderSql}
        LIMIT ? OFFSET ?
      `).all(...args, limit, offset);
      const out = rows.map(r => ({
        ecosystem: r.ecosystem,
        package: r.package_name,
        vuln: r.vuln_name,
        cve: r.cve,
        ghsa: r.ghsa,
        aliases: JSON.parse(r.aliases_json || '[]'),
        fixedAt: r.fixed_at,
        severity: r.severity,
        cvssScore: r.cvss_score,
        cvssVector: r.cvss_vector,
        severitySource: r.sev_source,
        baseVersions: (r.base_versions || '').split(',').filter(Boolean),
        fullVersions: (r.full_versions || '').split(',').filter(Boolean),
      }));
      return new Response(JSON.stringify({ total, summary, rows: out, limit, offset }), { headers: { 'Content-Type': 'application/json' } });
    }

    // New backported fixes per month (same filter shape as /browse). One fix =
    // one (package × vulnerability) in a given bucket. Pass `month=YYYY-MM` to
    // drill into that month, which switches the buckets to days.
    if (url.pathname === '/api/cgr-vex/histogram') {
      const eco = url.searchParams.get('eco') || '';
      const q   = url.searchParams.get('q')   || '';
      const month = url.searchParams.get('month') || '';
      const sevRaw = url.searchParams.get('sev') || '';
      const byDay = /^\d{4}-\d{2}$/.test(month);
      // Stack by ecosystem (default) or by severity band. Only the grouping
      // column and the pivot's zero-filled keys differ.
      const bySev = url.searchParams.get('stack') === 'severity';
      const sevFilter = isSeverityBand(sevRaw);
      const where = ['fixed_at IS NOT NULL'], args = [];
      if (eco) { where.push('ecosystem = ?'); args.push(eco); }
      if (byDay) { where.push('substr(fixed_at, 1, 7) = ?'); args.push(month); }
      if (q) {
        where.push('(package_name LIKE ? OR cve LIKE ? OR ghsa LIKE ? OR vuln_name LIKE ? OR aliases_json LIKE ?)');
        const like = `%${q}%`;
        args.push(like, like, like, like, like);
      }
      if (sevFilter) { where.push(`${VEX_SEV_ROW} = ?`); args.push(normSeverityBand(sevRaw)); }
      const whereSql = `WHERE ${where.join(' AND ')}`;
      const bucketExpr = byDay ? 'substr(fixed_at, 1, 10)' : 'substr(fixed_at, 1, 7)';
      const seriesExpr = bySev ? VEX_SEV_ROW : 'ecosystem';
      const seriesKeys = bySev ? SEVERITY_BANDS : VEX_ECOSYSTEMS;
      const rows = db.prepare(`
        SELECT bucket, series, COUNT(*) AS n FROM (
          SELECT ${bucketExpr} AS bucket, ${seriesExpr} AS series
          FROM vex ${bySev || sevFilter ? VEX_SEV_JOIN : ''} ${whereSql}
          -- ecosystem stays in the dedup key regardless of what we stack by, so
          -- both stack modes total identically.
          GROUP BY ecosystem, package_name, vuln_name, ${bucketExpr}, series
        ) GROUP BY bucket, series ORDER BY bucket ASC
      `).all(...args);
      // Pivot to one row per bucket with a per-series breakdown for stacking.
      const byBucket = new Map();
      for (const r of rows) {
        let e = byBucket.get(r.bucket);
        if (!e) { e = { bucket: r.bucket, ...Object.fromEntries(seriesKeys.map(k => [k, 0])) }; byBucket.set(r.bucket, e); }
        if (r.series in e) e[r.series] = r.n;
      }
      const points = [...byBucket.values()];
      return new Response(JSON.stringify({ points, stack: bySev ? 'severity' : 'ecosystem', granularity: byDay ? 'day' : 'month', month: byDay ? month : null }), { headers: { 'Content-Type': 'application/json' } });
    }

    // CVE severity enrichment for the VEX mirror (fire-and-forget).
    if (url.pathname === '/api/cgr-vex/severity' && req.method === 'POST') {
      if (vexSevState.running) {
        return new Response(JSON.stringify({ error: 'Severity enrichment already in progress', state: vexSevState }), { status: 409, headers: { 'Content-Type': 'application/json' } });
      }
      // ?retry=1 drops earlier NOT_FOUND/ERROR rows so those ids are looked up again.
      if (url.searchParams.get('retry')) {
        db.prepare(`DELETE FROM cve_severity WHERE severity IN ('NOT_FOUND','ERROR')`).run();
      }
      runVexSeveritySync().catch(() => {});
      return new Response(JSON.stringify({ started: true, state: vexSevState }), { status: 202, headers: { 'Content-Type': 'application/json' } });
    }

    // Lightweight client config. `selfManagedAuth` is true when the server runs
    // with its own workload identity (mints CGR/platform tokens itself) — the UI
    // hides the Settings/credential panel in that case to avoid confusion.
    if (url.pathname === '/api/config') {
      return new Response(JSON.stringify({ selfManagedAuth: !!CHAINGUARD_IDENTITY }), { headers: { 'Content-Type': 'application/json' } });
    }

    // Malware cache status
    if (url.pathname === '/api/cgr-malware/status') {
      return new Response(JSON.stringify(malwareStatus()), { headers: { 'Content-Type': 'application/json' } });
    }

    // Per-ecosystem cooldown windows (from the org's Libraries policy bindings),
    // used by the UI to badge versions still within their cooldown period.
    if (url.pathname === '/api/libraries/policy') {
      return new Response(JSON.stringify(await librariesPolicyData()), { headers: { 'Content-Type': 'application/json' } });
    }

    // Libraries policy management (policies tab).
    if (url.pathname.startsWith('/api/policies/')) {
      const json = (obj, status = 200) => new Response(JSON.stringify(obj), { status, headers: { 'Content-Type': 'application/json' } });
      if (!platformToken) return json({ error: 'No platform token — sign in with chainctl or paste a token in Settings' }, 503);
      try {
        if (url.pathname === '/api/policies/overview') {
          if (url.searchParams.get('refresh')) policyOverviewCache = { at: 0, data: null };
          return json({ ...(await policyOverview()), canWrite: policyWritesAllowed(req, srv) });
        }
        if (url.pathname === '/api/policies/org') {
          const org = url.searchParams.get('id') || '';
          if (!ORG_ID_RE.test(org)) return json({ error: 'id must be an organization id' }, 400);
          return json(await policyOrgData(org));
        }
        if (url.pathname === '/api/policies/action' && req.method === 'POST') {
          if (!policyWritesAllowed(req, srv)) return json({ error: 'Policy changes are only accepted from localhost. Set POLICY_ADMIN=1 to allow them from other hosts.' }, 403);
          const body = await req.json().catch(() => ({}));
          return json({ ok: true, output: await policyAction(body) });
        }
        return json({ error: 'not found' }, 404);
      } catch (err) {
        return json({ error: err.message }, err.status || 502);
      }
    }

    // Platform token management
    if (url.pathname === '/api/platform-token' && req.method === 'POST') {
      const body = await req.json().catch(() => ({}));
      const token = (body.token || '').trim();
      if (token && !tokenAudienceOk(token)) {
        const auds = parsePlatformTokenAudiences(token);
        return new Response(JSON.stringify({
          error: `Token has wrong audience (${auds ? auds.join(', ') : 'none'}). ` +
                 `Mint one with: chainctl auth token --audience ${EXPECTED_TOKEN_AUDIENCE}`,
        }), { status: 400, headers: { 'Content-Type': 'application/json' } });
      }
      setPlatformToken(token || null);
      return new Response(JSON.stringify({ ok: true, status: malwareStatus().platformToken }), { headers: { 'Content-Type': 'application/json' } });
    }

    if (url.pathname === '/api/platform-token/refresh' && req.method === 'POST') {
      const token = await refreshPlatformTokenViaChainctl();
      if (!token) return new Response(JSON.stringify({ error: 'chainctl refresh failed — check server logs' }), { status: 500, headers: { 'Content-Type': 'application/json' } });
      return new Response(JSON.stringify({ ok: true, status: malwareStatus().platformToken }), { headers: { 'Content-Type': 'application/json' } });
    }

    // Malware cache sync (fire-and-forget). Server kicks off the sync in the
    // background; client polls /api/cgr-malware/status for progress.
    if (url.pathname === '/api/cgr-malware/sync' && req.method === 'POST') {
      if (syncState.running) {
        return new Response(JSON.stringify({ error: 'Sync already in progress', status: malwareStatus() }), { status: 409, headers: { 'Content-Type': 'application/json' } });
      }
      const body = await req.json().catch(() => ({}));
      const full = body.full === true;
      // Client can supply a token to override the server-stored one (e.g. fresh paste from settings)
      const token = (body.platformToken || '').trim() || platformToken;
      if (body.platformToken?.trim()) setPlatformToken(body.platformToken.trim());
      if (!token) return new Response(JSON.stringify({ error: 'No platform token set — paste one in Settings first' }), { status: 401, headers: { 'Content-Type': 'application/json' } });

      runMalwareSync({ token, full }).catch(() => { /* err captured in syncState.error */ });

      return new Response(JSON.stringify({ started: true, status: malwareStatus() }), { status: 202, headers: { 'Content-Type': 'application/json' } });
    }

    if (url.pathname === '/api/cgr-malware/sync/cancel' && req.method === 'POST') {
      if (!syncState.running) {
        return new Response(JSON.stringify({ error: 'No sync running' }), { status: 409, headers: { 'Content-Type': 'application/json' } });
      }
      syncState.cancelled = true;
      return new Response(JSON.stringify({ ok: true }), { headers: { 'Content-Type': 'application/json' } });
    }

    // Malware enrichment (fire-and-forget).
    if (url.pathname === '/api/cgr-malware/enrich' && req.method === 'POST') {
      if (enrichState.running) {
        return new Response(JSON.stringify({ error: 'Enrichment already in progress', state: enrichState }), { status: 409, headers: { 'Content-Type': 'application/json' } });
      }
      // ?retry=1 clears earlier NOT_FOUND/ERROR stamps so those rows are fetched again.
      if (url.searchParams.get('retry')) {
        const eco = url.searchParams.get('eco');
        const sql = `UPDATE malware SET published_at = NULL WHERE published_at IN ('NOT_FOUND','ERROR')` + (eco ? ` AND ecosystem = ?` : '');
        eco ? db.prepare(sql).run(eco) : db.prepare(sql).run();
      }
      runMalwareEnrich().catch(() => {});
      return new Response(JSON.stringify({ started: true, state: enrichState }), { status: 202, headers: { 'Content-Type': 'application/json' } });
    }

    // Enrichment status.
    if (url.pathname === '/api/cgr-malware/enrich/status') {
      const counts = db.prepare(`
        SELECT
          COUNT(*) AS total,
          COUNT(CASE WHEN published_at IS NOT NULL AND published_at NOT IN ('NOT_FOUND','ERROR') THEN 1 END) AS enriched,
          COUNT(CASE WHEN published_at IS NULL THEN 1 END) AS pending,
          COUNT(CASE WHEN published_at IN ('NOT_FOUND','ERROR') THEN 1 END) AS unavailable
        FROM malware
      `).get();
      return new Response(JSON.stringify({ ...counts, enrichState: { ...enrichState } }), { headers: { 'Content-Type': 'application/json' } });
    }

    // MAL publication-date fetch (fire-and-forget) + its status.
    if (url.pathname === '/api/cgr-malware/mal-dates' && req.method === 'POST') {
      if (malPubState.running) {
        return new Response(JSON.stringify({ error: 'MAL date fetch already in progress', state: malPubState }), { status: 409, headers: { 'Content-Type': 'application/json' } });
      }
      runMalPublishedSync().catch(() => {});
      return new Response(JSON.stringify({ started: true, state: malPubState }), { status: 202, headers: { 'Content-Type': 'application/json' } });
    }
    if (url.pathname === '/api/cgr-malware/mal-dates/status') {
      return new Response(JSON.stringify({ ...malPublishedCounts(), state: { ...malPubState } }), { headers: { 'Content-Type': 'application/json' } });
    }

    // Who found it first: per package, our earliest block against the earliest
    // MAL advisory covering it. Shares the filter shape of /stats and /search.
    if (url.pathname === '/api/cgr-malware/first-finder' || url.pathname === '/api/cgr-malware/first-finder/packages') {
      const wantPackages = url.pathname.endsWith('/packages');
      const cacheKey = url.pathname + url.search;
      const cached = wantPackages ? null : statsCache.get(cacheKey);
      if (cached && cached.expiresAt > Date.now()) {
        return new Response(cached.result, { headers: { 'Content-Type': 'application/json', 'X-Cache': 'HIT' } });
      }

      const eco    = url.searchParams.get('eco')    || '';
      const source = url.searchParams.get('source') || '';
      const since  = url.searchParams.get('since')  || '';
      const until  = url.searchParams.get('until')  || '';
      const pub_since = url.searchParams.get('pub_since') || '';
      const pub_until = url.searchParams.get('pub_until') || '';

      // Our side of the race: every block the filters select that we didn't take
      // from OSV. A source chip narrows it further — pick 'chainguard' and the
      // question becomes "did our own analysis beat the MAL id?".
      const where = [`source <> 'osv'`];
      const args = [];
      if (eco)    { where.push('ecosystem = ?');   args.push(eco); }
      if (source) { where.push('source = ?');      args.push(source); }
      if (since)  { where.push('blocked_at >= ?'); args.push(since); }
      if (until)  { where.push('blocked_at <  ?'); args.push(until); }
      if (pub_since || pub_until) {
        where.push(`published_at IS NOT NULL AND published_at NOT IN ('NOT_FOUND','ERROR')`);
        if (pub_since) { where.push('published_at >= ?'); args.push(pub_since); }
        if (pub_until) { where.push('published_at <  ?'); args.push(pub_until); }
      }

      // The advisory side is deliberately unfiltered beyond the ecosystem: when a
      // MAL id was published is a fact about the package, not about the rows the
      // date and source chips happen to select.
      const malWhere = eco ? `AND m.ecosystem = ?` : '';
      const malArgs = eco ? [eco] : [];

      // Blocks placed before the blocklist existed are seeded from OSV's history,
      // so an advisory older than our first self-raised block was never raceable.
      // Derived rather than hard-coded so it tracks the data.
      const epoch = db.prepare(`SELECT MIN(blocked_at) AS m FROM malware WHERE source <> 'osv'`).get().m || '';

      const CTES = `
        WITH ours AS (
          SELECT ecosystem, package_name, MIN(blocked_at) AS first_block
          FROM malware WHERE ${where.join(' AND ')} GROUP BY 1, 2
        ),
        mal AS (
          SELECT m.ecosystem, m.package_name,
                 MIN(CASE WHEN p.published NOT IN ('NOT_FOUND','ERROR') THEN p.published END) AS first_mal,
                 MIN(CASE WHEN p.published NOT IN ('NOT_FOUND','ERROR') THEN p.malid END) AS first_malid
          FROM malware m LEFT JOIN mal_published p ON p.malid = m.malid
          WHERE m.malid LIKE 'MAL-%' ${malWhere} GROUP BY 1, 2
        ),
        race AS (
          SELECT ours.ecosystem, ours.package_name, first_block, first_mal, first_malid,
            CASE
              WHEN mal.package_name IS NULL THEN 'no_mal_id'
              WHEN first_mal IS NULL        THEN 'unknown'
              WHEN first_mal < ?            THEN 'pre_blocklist'
              WHEN first_block < first_mal  THEN 'ours_first'
              ELSE 'mal_first'
            END AS verdict
          FROM ours LEFT JOIN mal USING (ecosystem, package_name)
        )`;
      const raceArgs = [...args, ...malArgs, epoch];

      if (wantPackages) {
        const verdict = url.searchParams.get('verdict') || '';
        const limit  = Math.min(parseInt(url.searchParams.get('limit') || '100', 10) || 100, 1000);
        const offset = parseInt(url.searchParams.get('offset') || '0', 10) || 0;
        const vWhere = verdict ? `WHERE verdict = ?` : '';
        const vArgs = verdict ? [verdict] : [];
        const total = db.prepare(`${CTES} SELECT COUNT(*) AS n FROM race ${vWhere}`).get(...raceArgs, ...vArgs).n;
        // Widest margin first: the long leads are the interesting end of either list.
        const rows = db.prepare(`${CTES}
          SELECT *, (julianday(first_mal) - julianday(first_block)) * 86400.0 AS margin_s
          FROM race ${vWhere}
          ORDER BY margin_s IS NULL, abs(COALESCE(margin_s, 0)) DESC, first_block DESC
          LIMIT ? OFFSET ?`).all(...raceArgs, ...vArgs, limit, offset);
        return new Response(JSON.stringify({ total, rows, limit, offset }), { headers: { 'Content-Type': 'application/json' } });
      }

      const byVerdict = db.prepare(`${CTES} SELECT verdict, COUNT(*) AS n FROM race GROUP BY 1`).all(...raceArgs);
      const byEcoRows = db.prepare(`${CTES} SELECT ecosystem, verdict, COUNT(*) AS n FROM race GROUP BY 1, 2`).all(...raceArgs);
      const margins = db.prepare(`${CTES}
        SELECT verdict, AVG(julianday(first_mal) - julianday(first_block)) * 86400.0 AS mean_s
        FROM race WHERE verdict IN ('ours_first','mal_first') GROUP BY 1`).all(...raceArgs);

      const blank = () => ({ ours_first: 0, mal_first: 0, no_mal_id: 0, pre_blocklist: 0, unknown: 0 });
      const overall = blank();
      for (const r of byVerdict) overall[r.verdict] = r.n;
      const ecoMap = {};
      for (const r of byEcoRows) {
        if (!ecoMap[r.ecosystem]) ecoMap[r.ecosystem] = { ecosystem: r.ecosystem, ...blank() };
        ecoMap[r.ecosystem][r.verdict] = r.n;
      }
      const withPct = (o) => {
        const raced = o.ours_first + o.mal_first;
        return { ...o, packages: o.ours_first + o.mal_first + o.no_mal_id + o.pre_blocklist + o.unknown,
                 raced, pct_ours_first: raced ? Math.round(1000 * o.ours_first / raced) / 10 : null };
      };

      const body = JSON.stringify({
        overall: withPct(overall),
        byEco: Object.values(ecoMap).map(withPct).sort((a, b) => b.packages - a.packages),
        meanLead_s: margins.find(m => m.verdict === 'ours_first')?.mean_s ?? null,
        meanLag_s:  margins.find(m => m.verdict === 'mal_first')?.mean_s ?? null,
        epoch,
        malDates: { ...malPublishedCounts(), running: malPubState.running },
      });
      statsCache.set(cacheKey, { result: body, expiresAt: Date.now() + STATS_TTL });
      return new Response(body, { headers: { 'Content-Type': 'application/json' } });
    }

    // Detection lag statistics (TTL-cached for 30s per unique param string).
    if (url.pathname === '/api/cgr-malware/stats') {
      const cacheKey = url.search;
      const cached = statsCache.get(cacheKey);
      if (cached && cached.expiresAt > Date.now()) {
        return new Response(cached.result, { headers: { 'Content-Type': 'application/json', 'X-Cache': 'HIT' } });
      }

      const eco   = url.searchParams.get('eco')   || '';
      const since = url.searchParams.get('since') || '';
      const until = url.searchParams.get('until') || '';

      const pub_since = url.searchParams.get('pub_since') || '';
      const pub_until = url.searchParams.get('pub_until') || '';

      const source = url.searchParams.get('source') || '';

      // Filters that don't depend on a known publish date. These alone give the
      // denominator for the lag sample: how many entries the tab *would* cover
      // if every one of them could be dated.
      const baseWhere = [];
      const baseArgs = [];
      if (eco)    { baseWhere.push('ecosystem = ?');   baseArgs.push(eco); }
      if (source) { baseWhere.push('source = ?');      baseArgs.push(source); }
      if (since)  { baseWhere.push('blocked_at >= ?'); baseArgs.push(since); }
      if (until)  { baseWhere.push('blocked_at <  ?'); baseArgs.push(until); }

      // Lag is blocked_at - published_at, so every stat below needs a real
      // publish date. Undated rows ('NOT_FOUND'/'ERROR'/NULL) drop out here.
      const where = [`published_at IS NOT NULL`, `published_at NOT IN ('NOT_FOUND','ERROR')`, `blocked_at >= published_at`, ...baseWhere];
      const args = [...baseArgs];
      if (pub_since) { where.push('published_at >= ?'); args.push(pub_since); }
      if (pub_until) { where.push('published_at <  ?'); args.push(pub_until); }
      const whereSql = `WHERE ${where.join(' AND ')}`;

      const eligible = db.prepare(
        `SELECT COUNT(*) AS n FROM malware${baseWhere.length ? ` WHERE ${baseWhere.join(' AND ')}` : ''}`
      ).get(...baseArgs).n;
      const lagExpr = `(julianday(blocked_at) - julianday(published_at)) * 86400.0`;

      const overall = db.prepare(
        `SELECT COUNT(*) AS n, AVG(${lagExpr}) AS mean_s, MIN(${lagExpr}) AS min_s, MAX(${lagExpr}) AS max_s FROM malware ${whereSql}`
      ).get(...args);

      const percentileRows = overall.n > 0 ? db.prepare(`
        WITH ranked AS (
          SELECT ${lagExpr} AS lag_s, ROW_NUMBER() OVER (ORDER BY ${lagExpr}) AS rn, COUNT(*) OVER () AS total
          FROM malware ${whereSql}
        )
        SELECT
          AVG(CASE WHEN rn IN ((total+1)/2, (total+2)/2) THEN lag_s END) AS median_s,
          MAX(CASE WHEN rn = CAST(CEIL(total * 0.9) AS INTEGER) THEN lag_s END) AS p90_s,
          MAX(CASE WHEN rn = CAST(CEIL(total * 0.99) AS INTEGER) THEN lag_s END) AS p99_s
        FROM ranked
      `).get(...args) : null;

      // % detected within thresholds
      const thresholds = overall.n > 0 ? db.prepare(`
        SELECT
          ROUND(100.0 * SUM(CASE WHEN ${lagExpr} < 3600    THEN 1 ELSE 0 END) / COUNT(*), 1) AS pct_1h,
          ROUND(100.0 * SUM(CASE WHEN ${lagExpr} < 10800   THEN 1 ELSE 0 END) / COUNT(*), 1) AS pct_3h,
          ROUND(100.0 * SUM(CASE WHEN ${lagExpr} < 43200   THEN 1 ELSE 0 END) / COUNT(*), 1) AS pct_12h,
          ROUND(100.0 * SUM(CASE WHEN ${lagExpr} < 86400   THEN 1 ELSE 0 END) / COUNT(*), 1) AS pct_24h,
          ROUND(100.0 * SUM(CASE WHEN ${lagExpr} < 604800  THEN 1 ELSE 0 END) / COUNT(*), 1) AS pct_7d
        FROM malware ${whereSql}
      `).get(...args) : null;

      const byEco = db.prepare(
        `SELECT ecosystem, COUNT(*) AS n, AVG(${lagExpr}) AS mean_s FROM malware ${whereSql} GROUP BY ecosystem`
      ).all(...args);

      // Histogram grouped by (bucket, source) so the UI can render stacked bars
      const BUCKET_ORDER = ['<15m','<30m','<1h','1-6h','6-24h','1-7d','7-30d','>30d'];
      const bucketExpr = `CASE
        WHEN ${lagExpr} < 900     THEN '<15m'
        WHEN ${lagExpr} < 1800    THEN '<30m'
        WHEN ${lagExpr} < 3600    THEN '<1h'
        WHEN ${lagExpr} < 21600   THEN '1-6h'
        WHEN ${lagExpr} < 86400   THEN '6-24h'
        WHEN ${lagExpr} < 604800  THEN '1-7d'
        WHEN ${lagExpr} < 2592000 THEN '7-30d'
        ELSE '>30d'
      END`;
      const histRaw = db.prepare(`
        SELECT ${bucketExpr} AS bucket, COALESCE(source, 'unknown') AS src, COUNT(*) AS n
        FROM malware ${whereSql}
        GROUP BY bucket, src
      `).all(...args);

      const histMap = {};
      for (const r of histRaw) {
        if (!histMap[r.bucket]) histMap[r.bucket] = { bucket: r.bucket, n: 0, bySource: {} };
        histMap[r.bucket].n += r.n;
        histMap[r.bucket].bySource[r.src] = r.n;
      }
      const histogram = BUCKET_ORDER
        .map(b => histMap[b] || { bucket: b, n: 0, bySource: {} })
        .filter(b => b.n > 0);

      const body = JSON.stringify({
        overall: {
          ...overall,
          median_s: percentileRows?.median_s ?? null,
          p90_s:    percentileRows?.p90_s    ?? null,
          p99_s:    percentileRows?.p99_s    ?? null,
          ...thresholds,
          eligible,
        },
        byEco,
        histogram,
      });
      statsCache.set(cacheKey, { result: body, expiresAt: Date.now() + STATS_TTL });
      return new Response(body, { headers: { 'Content-Type': 'application/json' } });
    }

    // Malware search (filtered, server-side).
    if (url.pathname === '/api/cgr-malware/search') {
      const eco     = url.searchParams.get('eco')     || '';
      const q       = url.searchParams.get('q')       || '';
      const ver     = url.searchParams.get('version') || '';
      const reason  = url.searchParams.get('reason')  || '';
      const src     = url.searchParams.get('source')  || '';
      const since   = url.searchParams.get('since')   || '';
      const until   = url.searchParams.get('until')   || '';
      const exact     = url.searchParams.get('exact')     === '1';
      const lag_min_s = url.searchParams.get('lag_min_s') || '';
      const lag_max_s = url.searchParams.get('lag_max_s') || '';
      const pub_since = url.searchParams.get('pub_since') || '';
      const pub_until = url.searchParams.get('pub_until') || '';
      const limit   = Math.min(parseInt(url.searchParams.get('limit')  || '200', 10) || 200, 1000);
      const offset  = parseInt(url.searchParams.get('offset') || '0',  10) || 0;

      const where = eco ? ['ecosystem = ?'] : [];
      const args  = eco ? [eco] : [];
      if (q)     { where.push(exact ? 'package_name = ?' : 'package_name LIKE ?'); args.push(exact ? q : `%${q}%`); }
      if (ver)   { where.push(exact ? 'version = ?'      : 'version LIKE ?');      args.push(exact ? ver : `%${ver}%`); }
      if (reason){ where.push('reason_json LIKE ?');  args.push(`%${reason}%`); }
      if (src)   { where.push('source = ?');          args.push(src); }
      if (since) { where.push('blocked_at >= ?');     args.push(since); }
      if (until) { where.push('blocked_at <  ?');     args.push(until); }
      if (pub_since) { where.push(`published_at IS NOT NULL AND published_at NOT IN ('NOT_FOUND','ERROR') AND published_at >= ?`); args.push(pub_since); }
      if (pub_until) { where.push(`published_at IS NOT NULL AND published_at NOT IN ('NOT_FOUND','ERROR') AND published_at <  ?`); args.push(pub_until); }
      if (lag_min_s || lag_max_s) {
        where.push(`published_at IS NOT NULL AND published_at NOT IN ('NOT_FOUND','ERROR')`);
        const lagCol = `(julianday(blocked_at)-julianday(published_at))*86400.0`;
        if (lag_min_s) { where.push(`${lagCol} >= ?`); args.push(parseFloat(lag_min_s)); }
        if (lag_max_s) { where.push(`${lagCol} <  ?`); args.push(parseFloat(lag_max_s)); }
      }
      const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';

      const total = db.prepare(`SELECT COUNT(*) AS n FROM malware ${whereSql}`).get(...args).n;
      const lagOrder = (lag_min_s || lag_max_s)
        ? `(julianday(blocked_at)-julianday(published_at))*86400.0 ASC`
        : `blocked_at DESC`;
      const rows  = db.prepare(`
        SELECT package_name, version, scope, malid, source, blocked_at, ecosystem, reason_json, description, published_at
        FROM malware ${whereSql}
        ORDER BY ${lagOrder}
        LIMIT ? OFFSET ?
      `).all(...args, limit, offset);
      const SENTINELS = new Set(['NOT_FOUND', 'ERROR']);
      const out = rows.map(r => ({
        ...r,
        reason: JSON.parse(r.reason_json || '[]'),
        reason_json: undefined,
        published_at: (r.published_at && !SENTINELS.has(r.published_at)) ? r.published_at : null,
      }));
      return new Response(JSON.stringify({ total, rows: out, limit, offset }), { headers: { 'Content-Type': 'application/json' } });
    }

    // Per-day findings histogram (same filter shape as /search).
    if (url.pathname === '/api/cgr-malware/histogram') {
      const eco    = url.searchParams.get('eco')     || '';
      const q      = url.searchParams.get('q')       || '';
      const ver    = url.searchParams.get('version') || '';
      const reason = url.searchParams.get('reason')  || '';
      const src    = url.searchParams.get('source')  || '';
      const since  = url.searchParams.get('since')   || '';
      const until  = url.searchParams.get('until')   || '';
      const exact  = url.searchParams.get('exact')   === '1';
      const where = eco ? ['ecosystem = ?'] : [];
      const args  = eco ? [eco] : [];
      if (q)     { where.push(exact ? 'package_name = ?' : 'package_name LIKE ?'); args.push(exact ? q : `%${q}%`); }
      if (ver)   { where.push(exact ? 'version = ?'      : 'version LIKE ?');      args.push(exact ? ver : `%${ver}%`); }
      if (reason){ where.push('reason_json LIKE ?');  args.push(`%${reason}%`); }
      if (src)   { where.push('source = ?');          args.push(src); }
      if (since) { where.push('blocked_at >= ?');     args.push(since); }
      if (until) { where.push('blocked_at <  ?');     args.push(until); }
      const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
      const rows = db.prepare(`
        SELECT substr(blocked_at, 1, 10) AS day, COUNT(*) AS n
        FROM malware ${whereSql}
        GROUP BY day
        ORDER BY day
      `).all(...args);
      return new Response(JSON.stringify(rows), { headers: { 'Content-Type': 'application/json' } });
    }

    // All malware entries for one package (any version, any source).
    // Used by the npm tab to badge versions/packages flagged as malware.
    if (url.pathname === '/api/cgr-malware/check') {
      const rawPkg = url.searchParams.get('package') || '';
      const ecoParam = url.searchParams.get('eco') || 'npm';
      const ecoDbName = MALWARE_ECO_DB[ecoParam] || 'npm';
      // Maven coordinates are `group:artifact` upstream and in-DB, but the UI passes
      // `group/artifact` — normalise so both the lookup and reconcile match.
      // NuGet ids are case-insensitive; the feed stores them lowercased.
      const pkg = ecoDbName === 'Maven' ? rawPkg.replace('/', ':') : ecoDbName === 'NuGet' ? rawPkg.toLowerCase() : rawPkg;
      if (!pkg) return new Response(JSON.stringify({ rows: [], cooldown: {} }), { headers: { 'Content-Type': 'application/json' } });

      const readLocal = () => db.prepare(`
        SELECT package_name, version, scope, malid, source, blocked_at, reason_json, description
        FROM malware WHERE ecosystem = ? AND package_name = ?
      `).all(ecoDbName, pkg).map(r => ({ ...r, reason: JSON.parse(r.reason_json || '[]'), reason_json: undefined }));

      let out;
      if (!malwareWarm) {
        // Cold mirror (first fill in progress): serve live so results are correct
        // now instead of sparse. Read-only — doesn't touch the DB. Falls back to
        // whatever local data exists if the live call fails.
        const live = await liveMalwareLookup(ecoDbName, ecoDbName, pkg).catch(() => null);
        out = live || readLocal();
      } else {
        // Warm: self-heal against the live API (apiName === dbName for all three)
        // so cleared/added entries reconcile without a full sync. Best-effort.
        try { await reconcilePackage(ecoDbName, ecoDbName, pkg); }
        catch (err) { console.warn(`[pkg-check] reconcile failed for ${ecoDbName} ${pkg}: ${err.message}`); }
        out = readLocal();
      }
      // Authoritative per-version unblock times (org's own blocked pulls), best-effort.
      const cooldown = await authoritativeCooldown(ecoParam, pkg).catch(() => ({}));
      return new Response(JSON.stringify({ rows: out, cooldown }), { headers: { 'Content-Type': 'application/json' } });
    }

    // Bulk malware check for a list of package names (used by the Lockfile Scan
    // tab). One request, chunked IN() queries — avoids hundreds of round-trips.
    // Returns { results: { <package_name>: [ {version, scope, ...} ] } } keyed
    // only for names that have at least one malware entry.
    if (url.pathname === '/api/cgr-malware/bulk-check' && req.method === 'POST') {
      const body = await req.json().catch(() => ({}));
      const ecoParam = body.ecosystem || 'npm';
      const ecoDbName = MALWARE_ECO_DB[ecoParam] || 'npm';
      // Maven coordinates are `group:artifact` (colon) upstream and in-DB; callers
      // may pass `group/artifact` (slash) — normalise so the IN() query matches.
      const normName = n => (ecoDbName === 'Maven' ? n.replace('/', ':') : ecoDbName === 'NuGet' ? n.toLowerCase() : n);
      const names = Array.isArray(body.packages)
        ? [...new Set(body.packages.filter(n => typeof n === 'string' && n).map(normName))]
        : [];
      const SENTINELS = new Set(['NOT_FOUND', 'ERROR']);
      const results = {};
      const CHUNK = 500;
      for (let i = 0; i < names.length; i += CHUNK) {
        const chunk = names.slice(i, i + CHUNK);
        const placeholders = chunk.map(() => '?').join(',');
        const rows = db.prepare(`
          SELECT package_name, version, scope, malid, source, blocked_at, reason_json, description, published_at
          FROM malware
          WHERE ecosystem = ? AND package_name IN (${placeholders})
        `).all(ecoDbName, ...chunk);
        for (const r of rows) {
          (results[r.package_name] ||= []).push({
            version: r.version,
            scope: r.scope,
            malid: r.malid,
            source: r.source,
            blocked_at: r.blocked_at,
            reason: JSON.parse(r.reason_json || '[]'),
            description: r.description,
            published_at: (r.published_at && !SENTINELS.has(r.published_at)) ? r.published_at : null,
          });
        }
      }
      return new Response(JSON.stringify({ ecosystem: ecoDbName, results }), { headers: { 'Content-Type': 'application/json' } });
    }

    // Distinct reasons (for filter facets). Individual MAL-YYYY-N advisory IDs
    // are collapsed into a single "MAL-ID*" bucket; the row carries a
    // `searchAs` field so the client can submit a prefix to the search endpoint.
    if (url.pathname === '/api/cgr-malware/reasons') {
      const eco = url.searchParams.get('eco') || '';
      const ecoFilter = eco ? `AND m.ecosystem = ?` : '';
      const rows = db.prepare(`
        SELECT
          CASE WHEN je.value GLOB 'MAL-[0-9]*-[0-9]*' THEN 'MAL-ID*' ELSE je.value END AS reason,
          COUNT(DISTINCT m.rowid) AS n
        FROM malware m, json_each(m.reason_json) je
        WHERE 1=1 ${ecoFilter}
        GROUP BY reason
        ORDER BY reason COLLATE NOCASE
      `).all(...(eco ? [eco] : []));
      for (const r of rows) {
        if (r.reason === 'MAL-ID*') r.searchAs = 'MAL-';
      }
      return new Response(JSON.stringify(rows), { headers: { 'Content-Type': 'application/json' } });
    }

    // Distinct sources (for filter facets), commonest first. Source ids come
    // straight from upstream and their casing is inconsistent ('Datadog' vs
    // 'chainguard'), so they're returned verbatim — the search endpoint matches
    // them case-sensitively. Memoised: this is a full scan of the malware table.
    if (url.pathname === '/api/cgr-malware/sources') {
      if (!sourcesCache.rows || Date.now() - sourcesCache.at > SOURCES_TTL) {
        sourcesCache = {
          at: Date.now(),
          rows: db.prepare(`
            SELECT source, COUNT(*) AS n FROM malware
            WHERE source IS NOT NULL AND source <> ''
            GROUP BY source
            ORDER BY n DESC, source COLLATE NOCASE
          `).all(),
        };
      }
      return new Response(JSON.stringify(sourcesCache.rows), { headers: { 'Content-Type': 'application/json' } });
    }

    return new Response('Not found', { status: 404 });
  },
});

console.log(`Listening on http://localhost:${Number(process.env.PORT) || 3000}`);
// Graceful shutdown: stop accepting connections, give open requests time to
// finish, then close the DB so the WAL is checkpointed. The deadline stays
// under Kubernetes' default 30 s grace period so a rollout restart never
// waits for SIGKILL; long responses (DB download, sync stream) are cut there.
const SHUTDOWN_DEADLINE_MS = Number(process.env.SHUTDOWN_DEADLINE_MS) || 20000;
let shuttingDown = false;
async function shutdown(signal) {
  if (shuttingDown) process.exit(0); // second signal: exit now
  shuttingDown = true;
  console.log(`${signal} received; draining connections (up to ${SHUTDOWN_DEADLINE_MS / 1000}s)`);
  const drained = await Promise.race([
    server.stop().then(() => true),
    new Promise(r => setTimeout(() => r(false), SHUTDOWN_DEADLINE_MS)),
  ]);
  if (!drained) {
    console.log('Drain deadline reached; closing remaining connections');
    server.stop(true);
  }
  db.close();
  process.exit(0);
}
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
