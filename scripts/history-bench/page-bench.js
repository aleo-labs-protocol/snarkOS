// k6 benchmark for the paged historical mapping route:
//
//   GET /{network}/program/{id}/mapping/{name}/history/{height}/all?after={key}&limit={n}
//
// Run it from this directory, one profile per run:
//
//   k6 run -e PROFILE=density page-bench.js   # Page latency by height, from the start of coverage to the tip.
//   k6 run -e PROFILE=point   page-bench.js   # Single-key and batch reads by height, for the same keys.
//   k6 run -e PROFILE=limits  page-bench.js   # Page latency by `limit`, at the tip.
//   k6 run -e PROFILE=load    page-bench.js   # Parallel page fetches at rising concurrency.
//   k6 run -e PROFILE=walk    page-bench.js   # Parallel clients that each read a whole mapping.
//
// Common options (-e NAME=value):
//   BASE      http://localhost:3030     NETWORK  mainnet     API  v2 (or v1 for the unversioned routes)
//   MAPPINGS  comma list of program/mapping pairs, replaces the default list below.
//   SEED      1                         TIMEOUT  120s        OUT  result file (JSON)
// Profile options are next to each profile.
//
// The node limits each IP to `--rest-rps` requests per second (default 10). The load and walk
// profiles count the 429 responses; raise the limit on the node if they appear.

import http from 'k6/http';
import { sleep } from 'k6';
import { Counter, Trend } from 'k6/metrics';

const env = (name, fallback) => (__ENV[name] === undefined || __ENV[name] === '' ? fallback : __ENV[name]);
const envInt = (name, fallback) => parseInt(env(name, String(fallback)), 10);

const PROFILE = env('PROFILE', 'density');
const BASE = env('BASE', 'http://localhost:3030');
const NETWORK = env('NETWORK', 'mainnet');
const API = env('API', 'v2');
const ROOT = API === 'v1' ? `${BASE}/${NETWORK}` : `${BASE}/${API}/${NETWORK}`;
const TIMEOUT = env('TIMEOUT', '120s');
const SEED = envInt('SEED', 1);
const TUNNEL_RETRIES = envInt('TUNNEL_RETRIES', 30);
const MAX_LIMIT = 1024;
const MAX_BATCH = 128;

// The mappings to read.
const DEFAULT_MAPPINGS = [
  'credits.aleo/account',
  'credits.aleo/bonded',
  'credits.aleo/committee',
  'credits.aleo/delegated',
  'shield_swap.aleo/positions',
  'shield_swap.aleo/slots',
  'shield_swap.aleo/swap_execution_headers',
  'shield_swap.aleo/swap_outputs',
  'shield_swap.aleo/ticks',
  'shield_swap.aleo/used_blinded_addresses',
  'shield_swap.aleo/pools',
  'shield_swap.aleo/position_activity',
];
const MAPPINGS = env('MAPPINGS', DEFAULT_MAPPINGS.join(','))
  .split(',')
  .map(s => s.trim())
  .filter(Boolean);
const PROGRAMS = [...new Set(MAPPINGS.map(pm => pm.split('/')[0]))];

// The heights to read at, as positions in the program's covered range `[start, end]`.
const BUCKETS = [
  ['start', (s, e) => s],
  ['p25', (s, e) => s + Math.floor((e - s) * 0.25)],
  ['p50', (s, e) => s + Math.floor((e - s) * 0.5)],
  ['p75', (s, e) => s + Math.floor((e - s) * 0.75)],
  ['p90', (s, e) => s + Math.floor((e - s) * 0.9)],
  ['tip-10k', (s, e) => Math.max(s, e - 10000)],
  ['tip-100', (s, e) => Math.max(s, e - 100)],
  ['tip', (s, e) => e],
];
const BUCKET_NAMES = BUCKETS.map(b => b[0]);

// density: DENSITY_PAGES pages from the first key, REPS times per height.
const REPS = envInt('REPS', 3);
const DENSITY_PAGES = envInt('DENSITY_PAGES', 3);
// point: POINT_N single-key reads and POINT_BATCHES batch reads per height.
const POINT_N = envInt('POINT_N', 20);
const POINT_BATCHES = envInt('POINT_BATCHES', 5);
// limits: the `limit` values to compare.
const LIMITS = env('LIMITS', '1,16,128,1024').split(',').map(Number);
// load: one stage of STAGE_S seconds per concurrency level. LOAD_MAPPINGS defaults to the
// mappings that span more than one page at the tip. LOAD_BUCKETS are the heights to read at.
const LEVELS = env('LEVELS', '1,2,4,8,16,32').split(',').map(Number);
const STAGE_S = envInt('STAGE_S', 30);
const GAP_S = envInt('GAP_S', 5);
const LOAD_BUCKETS = env('LOAD_BUCKETS', 'tip,tip-100,tip-10k').split(',');
const LOAD_MAPPINGS = env('LOAD_MAPPINGS', '').split(',').map(s => s.trim()).filter(Boolean);
const CURSOR_PAGES = envInt('CURSOR_PAGES', 20);
// walk: WALKERS clients. Client i reads WALK_MAPPINGS[i % n] at WALK_BUCKET, to the end or WALK_MAX_PAGES.
const WALKERS = envInt('WALKERS', 4);
const WALK_MAPPINGS = env('WALK_MAPPINGS', 'credits.aleo/account').split(',').map(s => s.trim());
const WALK_BUCKET = env('WALK_BUCKET', 'tip');
const WALK_MAX_PAGES = envInt('WALK_MAX_PAGES', 500);
const DEPTHS = ['pages_0_9', 'pages_10_99', 'pages_100_999', 'pages_1000_up'];

// ---------------------------------------------------------------------------------------------
// Metrics. k6 needs every metric at init time, so each table cell has its own metric.
// ---------------------------------------------------------------------------------------------

const metricName = (...parts) => parts.join('__').replace(/[^a-zA-Z0-9_]/g, '_');
const trends = {};
const counters = {};
const trend = (isTime, ...parts) => {
  const name = metricName(...parts);
  trends[name] = trends[name] || new Trend(name, isTime);
  return trends[name];
};
const counter = (...parts) => {
  const name = metricName(...parts);
  counters[name] = counters[name] || new Counter(name);
  return counters[name];
};

trend(true, 'ctl_ms');
counter('errors');
counter('rate_limited');
counter('absent_mapping');
counter('tunnel_retries');

if (PROFILE === 'density') {
  for (const pm of MAPPINGS) {
    trend(true, 'cold_ms', pm);
    for (const b of BUCKET_NAMES) {
      trend(true, 'd_ms', pm, b);
      trend(false, 'd_entries', pm, b);
      trend(false, 'd_bytes', pm, b);
    }
  }
} else if (PROFILE === 'point') {
  for (const pm of MAPPINGS) {
    for (const b of BUCKET_NAMES) {
      trend(true, 'pt_ms', pm, b);
      trend(false, 'pt_null', pm, b);
      trend(true, 'batch_ms', pm, b);
      trend(false, 'batch_keys', pm, b);
    }
  }
} else if (PROFILE === 'limits') {
  for (const pm of MAPPINGS) {
    for (const l of LIMITS) {
      trend(true, 'lim_ms', pm, `l${l}`);
      trend(false, 'lim_entries', pm, `l${l}`);
    }
  }
} else if (PROFILE === 'load') {
  for (const c of LEVELS) {
    trend(true, 'load_ms', `c${c}`);
    trend(true, 'load_ctl_ms', `c${c}`);
    counter('load_entries', `c${c}`);
    counter('load_bytes', `c${c}`);
    counter('load_fail', `c${c}`);
    counter('load_429', `c${c}`);
  }
} else if (PROFILE === 'walk') {
  for (const d of DEPTHS) trend(true, 'walk_ms', d);
  trend(true, 'walk_total_ms');
  trend(false, 'walk_total_pages');
  trend(false, 'walk_total_entries');
  counter('walk_complete');
  counter('walk_truncated');
} else {
  throw new Error(`Unknown PROFILE '${PROFILE}'`);
}

// ---------------------------------------------------------------------------------------------
// Options.
// ---------------------------------------------------------------------------------------------

function scenarios() {
  if (PROFILE === 'load') {
    const out = {};
    LEVELS.forEach((c, i) => {
      const startTime = `${i * (STAGE_S + GAP_S)}s`;
      const common = { duration: `${STAGE_S}s`, startTime, gracefulStop: '120s', env: { LEVEL: String(c) } };
      out[`load_c${c}`] = { executor: 'constant-vus', vus: c, exec: 'loadIteration', ...common };
      // One slow client of a cheap route, to see what the page load does to other requests.
      out[`ctl_c${c}`] = { executor: 'constant-vus', vus: 1, exec: 'loadControl', ...common };
    });
    return out;
  }
  if (PROFILE === 'walk') {
    return { walk: { executor: 'per-vu-iterations', vus: WALKERS, iterations: 1, maxDuration: '6h', exec: 'walk' } };
  }
  return { [PROFILE]: { executor: 'per-vu-iterations', vus: 1, iterations: 1, maxDuration: '6h', exec: PROFILE } };
}

export const options = {
  scenarios: scenarios(),
  setupTimeout: '30m',
  summaryTrendStats: ['count', 'min', 'med', 'avg', 'p(90)', 'p(95)', 'p(99)', 'max'],
  // One `name` per route keeps the built-in HTTP metrics from growing with each URL.
  systemTags: ['status', 'method', 'name', 'scenario'],
};

// ---------------------------------------------------------------------------------------------
// Requests.
// ---------------------------------------------------------------------------------------------

function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const rng = mulberry32(SEED * 7919 + (typeof __VU === 'number' ? __VU : 0));
const pick = list => list[Math.floor(rng() * list.length)];
function shuffled(list) {
  const out = list.slice();
  for (let i = out.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out;
}

let warned = 0;
function warn(message) {
  if (warned++ < 20) console.warn(message);
}

// A `kubectl port-forward` tunnel can drop and come back. Wait for it, so that a restart does not
// void the run. A request that needed a retry is not a clean sample: `tunnel_retries` counts them.
function get(url, name) {
  for (let attempt = 0; ; attempt++) {
    const res = http.get(url, { tags: { name }, timeout: TIMEOUT });
    if (res.status !== 0 || attempt >= TUNNEL_RETRIES) return res;
    counters.tunnel_retries.add(1);
    sleep(2);
  }
}

function pageUrl(pm, height, after, limit) {
  const [program, mapping] = pm.split('/');
  const query = [];
  if (after !== null && after !== undefined) query.push(`after=${encodeURIComponent(after)}`);
  if (limit !== undefined) query.push(`limit=${limit}`);
  return `${ROOT}/program/${program}/mapping/${mapping}/history/${height}/all${query.length ? `?${query.join('&')}` : ''}`;
}

// Reads one page. `kind` is 'ok', 'absent' (the mapping does not exist at the height), 'limited' or 'error'.
function getPage(pm, height, after, limit) {
  const res = get(pageUrl(pm, height, after, limit), 'page');
  const out = { ms: res.timings.duration, bytes: res.body ? res.body.length : 0, status: res.status };
  if (res.status === 200) {
    try {
      const body = res.json();
      return { ...out, kind: 'ok', entries: body.entries, next: body.next };
    } catch (e) {
      warn(`Bad page body for ${pm} at ${height}: ${e}`);
      return { ...out, kind: 'error' };
    }
  }
  if (res.status === 429) return { ...out, kind: 'limited' };
  // The unversioned routes answer every error with 500.
  if (res.body && String(res.body).includes('No mapping')) return { ...out, kind: 'absent' };
  warn(`${res.status} for ${pm} at ${height} (after=${after}): ${String(res.body).slice(0, 160)} ${res.error || ''}`);
  return { ...out, kind: 'error' };
}

function count(page) {
  if (page.kind === 'limited') counters.rate_limited.add(1);
  else if (page.kind === 'absent') counters.absent_mapping.add(1);
  else if (page.kind === 'error') counters.errors.add(1);
}

function control(metric) {
  const res = get(`${ROOT}/block/height/latest`, 'control');
  if (res.status === 200) metric.add(res.timings.duration);
  else if (res.status === 429) counters.rate_limited.add(1);
  else counters.errors.add(1);
}

// ---------------------------------------------------------------------------------------------
// Setup.
// ---------------------------------------------------------------------------------------------

export function setup() {
  const must = (url, name) => {
    const res = get(url, name);
    if (res.status !== 200) throw new Error(`${url} returned ${res.status}: ${res.body} ${res.error || ''}`);
    return res.json();
  };
  const tip = must(`${ROOT}/block/height/latest`, 'control');
  const data = { root: ROOT, profile: PROFILE, tip, startedAt: new Date().toISOString(), programs: {}, mappings: {} };

  for (const program of PROGRAMS) {
    const ranges = must(`${ROOT}/program/${program}/history/ranges`, 'ranges');
    if (!ranges.length) throw new Error(`The node has no history for ${program}`);
    const [start, end] = ranges[ranges.length - 1];
    const heights = {};
    for (const [name, at] of BUCKETS) heights[name] = at(start, end);
    data.programs[program] = { ranges, start, end, heights };
    // Report the mappings of the program that the run does not cover.
    const source = get(`${ROOT}/program/${program}`, 'program');
    if (source.status === 200) {
      const onChain = [...String(source.json()).matchAll(/mapping (\w+):/g)].map(m => m[1]);
      const used = MAPPINGS.filter(pm => pm.startsWith(`${program}/`)).map(pm => pm.split('/')[1]);
      const unused = onChain.filter(m => !used.includes(m));
      if (unused.length) console.log(`${program}: mappings not in this run: ${unused.join(', ')}`);
    }
  }

  // The second tip read shows whether the node is still syncing.
  sleep(2);
  data.tipRate = (must(`${ROOT}/block/height/latest`, 'control') - tip) / 2;
  if (data.tipRate > 2) console.warn(`The node height rises by ${data.tipRate} blocks/s: it is syncing, expect noise.`);

  for (const pm of MAPPINGS) {
    const program = pm.split('/')[0];
    const tipHeight = data.programs[program].heights.tip;
    const info = { cursors: [null], keys: [], multiPage: false, absentAtTip: false };
    data.mappings[pm] = info;
    if (PROFILE === 'density' || PROFILE === 'walk') continue;
    // Collect the page cursors (load, limits) or the keys (point) of the mapping at the tip.
    const pages = PROFILE === 'point' ? 1 : CURSOR_PAGES;
    let after = null;
    for (let i = 0; i < pages; i++) {
      const page = getPage(pm, tipHeight, after, MAX_LIMIT);
      if (page.kind === 'absent') info.absentAtTip = true;
      if (page.kind !== 'ok') break;
      if (PROFILE === 'point') {
        info.keys = page.entries.map(e => e.key).filter(k => typeof k === 'string' && !/[,{\s]/.test(k));
      }
      if (page.next === null) break;
      info.multiPage = true;
      info.cursors.push(page.next);
      after = page.next;
    }
  }
  return data;
}

// ---------------------------------------------------------------------------------------------
// Profiles.
// ---------------------------------------------------------------------------------------------

// Reads `pages` pages from the first key. Calls `record` for each page that the node returned.
function readPages(pm, height, pages, record) {
  let after = null;
  for (let i = 0; i < pages; i++) {
    const page = getPage(pm, height, after, MAX_LIMIT);
    count(page);
    if (page.kind !== 'ok') return page.kind;
    record(page, i);
    if (page.next === null) break;
    after = page.next;
  }
  return 'ok';
}

export function density(data) {
  for (let i = 0; i < 10; i++) control(trends.ctl_ms);
  for (const pm of MAPPINGS) {
    const heights = data.programs[pm.split('/')[0]].heights;
    // All heights of a key are adjacent in the store, so the first read of the mapping loads the
    // blocks that every later height reads. Time it apart from the warm reads.
    readPages(pm, heights.tip, DENSITY_PAGES, page => trends[metricName('cold_ms', pm)].add(page.ms));
    for (let rep = 0; rep < REPS; rep++) {
      for (const b of shuffled(BUCKET_NAMES)) {
        readPages(pm, heights[b], DENSITY_PAGES, page => {
          trends[metricName('d_ms', pm, b)].add(page.ms);
          trends[metricName('d_entries', pm, b)].add(page.entries.length);
          trends[metricName('d_bytes', pm, b)].add(page.bytes);
        });
      }
      control(trends.ctl_ms);
    }
  }
}

export function point(data) {
  for (let i = 0; i < 10; i++) control(trends.ctl_ms);
  for (const pm of MAPPINGS) {
    const [program, mapping] = pm.split('/');
    const heights = data.programs[program].heights;
    const keys = data.mappings[pm].keys;
    if (!keys.length) {
      console.warn(`${pm}: no keys at the tip, skipped`);
      continue;
    }
    for (const b of shuffled(BUCKET_NAMES)) {
      const base = `${ROOT}/program/${program}/mapping/${mapping}`;
      let absent = false;
      const check = res => {
        if (res.status === 200) return true;
        if (res.status === 429) counters.rate_limited.add(1);
        else if (String(res.body).includes('No mapping')) {
          counters.absent_mapping.add(1);
          absent = true;
        } else {
          counters.errors.add(1);
          warn(`${res.status} for ${pm} at ${b}: ${String(res.body).slice(0, 160)}`);
        }
        return false;
      };
      for (let i = 0; i < POINT_N && !absent; i++) {
        const res = get(`${base}/${encodeURIComponent(pick(keys))}/history/${heights[b]}`, 'point');
        if (!check(res)) continue;
        trends[metricName('pt_ms', pm, b)].add(res.timings.duration);
        trends[metricName('pt_null', pm, b)].add(res.body === 'null' ? 1 : 0);
      }
      for (let i = 0; i < POINT_BATCHES && !absent; i++) {
        const batch = shuffled(keys).slice(0, MAX_BATCH);
        const res = get(`${base}/history/${heights[b]}?keys=${batch.map(encodeURIComponent).join(',')}`, 'batch');
        if (!check(res)) continue;
        trends[metricName('batch_ms', pm, b)].add(res.timings.duration);
        trends[metricName('batch_keys', pm, b)].add(batch.length);
      }
    }
    control(trends.ctl_ms);
  }
}

export function limits(data) {
  for (let i = 0; i < 10; i++) control(trends.ctl_ms);
  for (const pm of MAPPINGS) {
    const info = data.mappings[pm];
    if (info.absentAtTip) continue;
    const height = data.programs[pm.split('/')[0]].heights.tip;
    for (let rep = 0; rep < REPS; rep++) {
      for (const l of shuffled(LIMITS)) {
        // The first page, then a page from a random cursor.
        for (const after of [null, pick(info.cursors)]) {
          const page = getPage(pm, height, after, l);
          count(page);
          if (page.kind !== 'ok') continue;
          trends[metricName('lim_ms', pm, `l${l}`)].add(page.ms);
          trends[metricName('lim_entries', pm, `l${l}`)].add(page.entries.length);
        }
      }
    }
    control(trends.ctl_ms);
  }
}

function loadMappings(data) {
  if (LOAD_MAPPINGS.length) return LOAD_MAPPINGS;
  const multi = MAPPINGS.filter(pm => data.mappings[pm].multiPage);
  return multi.length ? multi : MAPPINGS.filter(pm => !data.mappings[pm].absentAtTip);
}

export function loadIteration(data) {
  const level = `c${__ENV.LEVEL}`;
  const pm = pick(loadMappings(data));
  const height = data.programs[pm.split('/')[0]].heights[pick(LOAD_BUCKETS)];
  const page = getPage(pm, height, pick(data.mappings[pm].cursors), MAX_LIMIT);
  if (page.kind === 'ok') {
    trends[metricName('load_ms', level)].add(page.ms);
    counters[metricName('load_entries', level)].add(page.entries.length);
    counters[metricName('load_bytes', level)].add(page.bytes);
  } else if (page.kind === 'limited') {
    counters[metricName('load_429', level)].add(1);
    // Do not spin on the rate limiter.
    sleep(0.1);
  } else {
    counters[metricName('load_fail', level)].add(1);
  }
}

export function loadControl() {
  control(trends[metricName('load_ctl_ms', `c${__ENV.LEVEL}`)]);
  sleep(0.5);
}

export function walk(data) {
  const pm = WALK_MAPPINGS[(__VU - 1) % WALK_MAPPINGS.length];
  const height = data.programs[pm.split('/')[0]].heights[WALK_BUCKET];
  if (__VU === 1) for (let i = 0; i < 5; i++) control(trends.ctl_ms);
  const started = Date.now();
  let after = null;
  let pages = 0;
  let entries = 0;
  let retries = 0;
  for (;;) {
    const page = getPage(pm, height, after, MAX_LIMIT);
    count(page);
    if (page.kind === 'limited' && retries++ < 100) {
      sleep(0.2);
      continue;
    }
    if (page.kind !== 'ok') return;
    const depth = pages < 10 ? 0 : pages < 100 ? 1 : pages < 1000 ? 2 : 3;
    trends[metricName('walk_ms', DEPTHS[depth])].add(page.ms);
    pages += 1;
    entries += page.entries.length;
    if (page.next === null) {
      counters.walk_complete.add(1);
      break;
    }
    if (pages >= WALK_MAX_PAGES) {
      counters.walk_truncated.add(1);
      break;
    }
    after = page.next;
  }
  trends.walk_total_ms.add(Date.now() - started);
  trends.walk_total_pages.add(pages);
  trends.walk_total_entries.add(entries);
}

// ---------------------------------------------------------------------------------------------
// Summary.
// ---------------------------------------------------------------------------------------------

function table(headers, rows) {
  const cells = [headers, ...rows].map(row => row.map(c => (c === null || c === undefined ? '-' : String(c))));
  const widths = headers.map((_, i) => Math.max(...cells.map(row => row[i].length)));
  const line = row => row.map((c, i) => (i === 0 ? c.padEnd(widths[i]) : c.padStart(widths[i]))).join('  ');
  return [line(cells[0]), widths.map(w => '-'.repeat(w)).join('  '), ...cells.slice(1).map(line)].join('\n');
}

export function handleSummary(summary) {
  const data = summary.setup_data;
  if (!data) return { stdout: '\nThe setup failed: no results.\n' };
  const values = (...parts) => {
    const metric = summary.metrics[metricName(...parts)];
    return metric && metric.values && (metric.values.count === undefined || metric.values.count > 0) ? metric.values : null;
  };
  const num = (v, digits = 0) => (v === null || v === undefined ? null : v.toFixed(digits));
  const stat = (v, key, digits = 0) => (v ? num(v[key], digits) : null);
  const total = (...parts) => {
    const v = values(...parts);
    return v ? v.count : 0;
  };
  const out = [];
  const ctl = values('ctl_ms');

  out.push(`\n=== history page bench: ${PROFILE} ===`);
  out.push(`node ${data.root}  height ${data.tip} (+${data.tipRate} blocks/s)  started ${data.startedAt}`);
  for (const [program, p] of Object.entries(data.programs || {})) {
    out.push(`${program}: covered ${JSON.stringify(p.ranges)}`);
  }
  if (ctl) {
    out.push(`control (block/height/latest): med ${num(ctl.med)} ms, p95 ${num(ctl['p(95)'])} ms, n ${ctl.count}`);
    out.push('All times include the control time: it is the cost of the tunnel and of an empty request.');
  }
  out.push(
    `errors ${total('errors')}  rate limited (429) ${total('rate_limited')}  mapping absent at height ${total('absent_mapping')}  ` +
      `tunnel retries ${total('tunnel_retries')}`
  );

  if (PROFILE === 'density') {
    for (const pm of MAPPINGS) {
      const heights = data.programs[pm.split('/')[0]].heights;
      const cold = values('cold_ms', pm);
      out.push(`\n${pm}   first read (cold): ${cold ? `${num(cold.max)} ms max over ${cold.count} pages` : 'none'}`);
      const first = BUCKET_NAMES.map(b => values('d_ms', pm, b)).find(Boolean);
      const rows = BUCKET_NAMES.map(b => {
        const ms = values('d_ms', pm, b);
        const entries = values('d_entries', pm, b);
        const bytes = values('d_bytes', pm, b);
        return [
          b,
          heights[b],
          ms ? ms.count : 0,
          stat(ms, 'min'),
          stat(ms, 'med'),
          stat(ms, 'p(95)'),
          stat(ms, 'max'),
          stat(entries, 'avg', 1),
          bytes ? num(bytes.avg / 1024, 1) : null,
          ms && first ? num(ms.med / first.med, 2) : null,
        ];
      });
      out.push(table(['height', 'block', 'pages', 'min ms', 'med ms', 'p95 ms', 'max ms', 'entries/page', 'KiB/page', 'x first'], rows));
    }
  } else if (PROFILE === 'point') {
    for (const pm of MAPPINGS) {
      const heights = data.programs[pm.split('/')[0]].heights;
      out.push(`\n${pm}   (${data.mappings[pm].keys.length} keys taken from the first page at the tip)`);
      const rows = BUCKET_NAMES.map(b => {
        const pt = values('pt_ms', pm, b);
        const nul = values('pt_null', pm, b);
        const batch = values('batch_ms', pm, b);
        const keys = values('batch_keys', pm, b);
        return [
          b,
          heights[b],
          stat(pt, 'med'),
          stat(pt, 'p(95)'),
          stat(pt, 'max'),
          nul ? num(nul.avg * 100) : null,
          stat(batch, 'med'),
          stat(batch, 'max'),
          stat(keys, 'avg'),
        ];
      });
      out.push(table(['height', 'block', '1 key med', 'p95', 'max', 'null %', 'batch med', 'max', 'batch keys'], rows));
    }
  } else if (PROFILE === 'limits') {
    for (const pm of MAPPINGS) {
      out.push(`\n${pm}   (at the tip, ${data.mappings[pm].cursors.length} cursors)`);
      const rows = LIMITS.map(l => {
        const ms = values('lim_ms', pm, `l${l}`);
        const entries = values('lim_entries', pm, `l${l}`);
        return [l, ms ? ms.count : 0, stat(ms, 'min'), stat(ms, 'med'), stat(ms, 'p(95)'), stat(ms, 'max'), stat(entries, 'avg', 1)];
      });
      out.push(table(['limit', 'pages', 'min ms', 'med ms', 'p95 ms', 'max ms', 'entries/page'], rows));
    }
  } else if (PROFILE === 'load') {
    out.push(`\nmappings: ${loadMappings(data).join(', ')}`);
    out.push(`heights: ${LOAD_BUCKETS.join(', ')}   stage: ${STAGE_S} s per level`);
    const rows = LEVELS.map(c => {
      const ms = values('load_ms', `c${c}`);
      const ctlMs = values('load_ctl_ms', `c${c}`);
      const entries = values('load_entries', `c${c}`);
      const bytes = values('load_bytes', `c${c}`);
      return [
        c,
        ms ? ms.count : 0,
        ms ? num(ms.count / STAGE_S, 1) : null,
        entries ? num(entries.count / STAGE_S) : null,
        bytes ? num(bytes.count / STAGE_S / 1048576, 2) : null,
        stat(ms, 'med'),
        stat(ms, 'p(95)'),
        stat(ms, 'p(99)'),
        stat(ms, 'max'),
        stat(ctlMs, 'med'),
        stat(ctlMs, 'max'),
        total('load_429', `c${c}`),
        total('load_fail', `c${c}`),
      ];
    });
    out.push(
      table(['clients', 'pages', 'pages/s', 'entries/s', 'MiB/s', 'med ms', 'p95 ms', 'p99 ms', 'max ms', 'ctl med', 'ctl max', '429', 'failed'], rows)
    );
  } else if (PROFILE === 'walk') {
    out.push(`\n${WALKERS} clients, mappings ${WALK_MAPPINGS.join(', ')} at ${WALK_BUCKET}, at most ${WALK_MAX_PAGES} pages each`);
    const rows = DEPTHS.map(d => {
      const ms = values('walk_ms', d);
      return [d, ms ? ms.count : 0, stat(ms, 'min'), stat(ms, 'med'), stat(ms, 'p(95)'), stat(ms, 'max')];
    });
    out.push(table(['page index', 'pages', 'min ms', 'med ms', 'p95 ms', 'max ms'], rows));
    const t = values('walk_total_ms');
    const pages = values('walk_total_pages');
    const entries = values('walk_total_entries');
    if (t) {
      out.push(
        `per client: ${num(t.avg / 1000, 1)} s, ${num(pages.avg)} pages, ${num(entries.avg)} entries, ` +
          `${num((entries.avg / t.avg) * 1000)} entries/s  (complete ${total('walk_complete')}, cut off ${total('walk_truncated')})`
      );
    }
  }

  const text = `${out.join('\n')}\n`;
  const file = env('OUT', `page-bench-${PROFILE}-${Date.now()}.json`);
  const report = { profile: PROFILE, seed: SEED, mappings: MAPPINGS, setup: data, metrics: {} };
  for (const [name, metric] of Object.entries(summary.metrics)) {
    if (name in trends || name in counters) report.metrics[name] = metric.values;
  }
  return { stdout: `${text}\nresult file: ${file}\n`, [file]: JSON.stringify(report, null, 2), [file.replace(/\.json$/, '.txt')]: text };
}
