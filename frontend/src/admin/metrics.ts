// Client-side reader for the Prometheus text exposition format (0.0.4) —
// the format `GET /api/v1/admin/metrics` serves (src/ops.rs). The admin
// console used to dump that text verbatim: one line per series, one line
// per histogram bucket, one line per label combination — a wall no operator
// can scan. This module folds the text into metric *families* (histogram
// `_bucket`/`_sum`/`_count` parts merged back under their base name, prometheus
// crate semantics), keeps labeled histograms per series (a `HistogramVec`
// emits one ladder per label combination — HTTP latency is one series per
// route×method), and derives the concern-first views the Metrics tab renders
// (failed APIs, slow APIs, rate-limit violations, auth attempts) plus the
// since-last-reload diff. Pure functions, no React — unit-tested in
// metrics.test.ts.

export type MetricType = 'counter' | 'gauge' | 'histogram' | 'untyped'

export interface MetricSample {
  labels: Record<string, string>
  value: number
}

export interface HistogramBucket {
  /** Upper bound of the bucket; Infinity for the +Inf bucket. */
  le: number
  /** Cumulative count of observations at or below `le`. */
  cumulative: number
}

/** One labeled histogram series: a bucket ladder + sum/count per label set. */
export interface HistogramSeries {
  /** The series' label set, `le` excluded (empty for label-less histograms). */
  labels: Record<string, string>
  /** Sorted by `le` ascending; the last is +Inf. */
  buckets: HistogramBucket[]
  sum: number | null
  count: number | null
}

export interface MetricFamily {
  name: string
  help: string
  type: MetricType
  /** Direct samples (counter / gauge / untyped). Empty for histograms. */
  samples: MetricSample[]
  /**
   * Aggregate histogram buckets across `series` (cumulative counts add per
   * `le`); for a single series these ARE that series' values. Sorted by `le`
   * ascending; the last is +Inf.
   */
  buckets: HistogramBucket[]
  sum: number | null
  count: number | null
  /** Histogram components grouped per label set; empty for non-histograms. */
  series: HistogramSeries[]
  /** Union of label keys across samples, in first-seen order. */
  labelKeys: string[]
}

// Label values escape `"` and `\`; HELP text additionally escapes spaces.
function unescape(s: string): string {
  return s.replace(/\\(n|\\|"| )/g, (_, c: string) => (c === 'n' ? '\n' : c === ' ' ? ' ' : c))
}

const LABEL_RE = /([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"/g

function parseLabels(src: string): Record<string, string> {
  const labels: Record<string, string> = {}
  for (const m of src.matchAll(LABEL_RE)) labels[m[1]] = unescape(m[2])
  return labels
}

// Prometheus numerics: plain floats, plus the +Inf/-Inf/NaN spellings the
// exposition format uses. Returned NaN marks "unparseable" — callers drop it.
function parseValue(tok: string): number {
  if (tok === '+Inf') return Infinity
  if (tok === '-Inf') return -Infinity
  return Number(tok)
}

/**
 * Parse Prometheus text exposition into metric families. Malformed lines are
 * skipped, never thrown: the endpoint is a debug surface and a partial read
 * beats a crashed panel. Histogram `_bucket`/`_sum`/`_count` lines fold into
 * the family named by their base (TYPE histogram); `_created` lines (another
 * exporters' convention) are dropped.
 */
export function parsePrometheus(text: string): MetricFamily[] {
  const help = new Map<string, string>()
  const types = new Map<string, string>()
  // metric name → samples, in encounter order
  const series = new Map<string, MetricSample[]>()

  for (const rawLine of text.split('\n')) {
    const line = rawLine.trim()
    if (!line) continue
    if (line.startsWith('#')) {
      const t = line.split(/\s+/)
      if (t[0] !== '#' || t.length < 3) continue
      if (t[1] === 'HELP') help.set(t[2], unescape(t.slice(3).join(' ')))
      else if (t[1] === 'TYPE') types.set(t[2], t[3])
      continue
    }
    // Sample line: `name{labels} value [timestamp]` — or bare `name value`.
    const brace = line.indexOf('{')
    let name: string
    let labelsSrc = ''
    let rest: string
    if (brace >= 0) {
      // The closing brace is the LAST one on the line: values and the
      // optional timestamp are numeric and never contain `}`.
      const close = line.lastIndexOf('}')
      if (close < brace) continue
      name = line.slice(0, brace)
      labelsSrc = line.slice(brace + 1, close)
      rest = line.slice(close + 1)
    } else {
      const sp = line.indexOf(' ')
      if (sp < 0) continue
      name = line.slice(0, sp)
      rest = line.slice(sp + 1)
    }
    const valueTok = rest.trim().split(/\s+/)[0]
    if (valueTok === undefined) continue
    const value = parseValue(valueTok)
    if (Number.isNaN(value)) continue
    const sample: MetricSample = { labels: parseLabels(labelsSrc), value }
    const list = series.get(name)
    if (list) list.push(sample)
    else series.set(name, [sample])
  }

  return fold(series, types, help)
}

const BUCKET = '_bucket'
const SUM = '_sum'
const COUNT = '_count'
const CREATED = '_created'

/** Canonical identity of a label set: entries sorted, then serialized. */
function seriesKey(labels: Record<string, string>): string {
  return JSON.stringify(Object.entries(labels).sort())
}

/** A copy of `labels` without the histogram-only `le` key. */
function withoutLe(labels: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(labels)) if (k !== 'le') out[k] = v
  return out
}

/** Histogram collection state while folding: family name → label set → parts. */
interface RawHistSeries {
  labels: Record<string, string>
  buckets: HistogramBucket[]
  sum: number | null
  count: number | null
}

function sortBuckets(buckets: HistogramBucket[]): HistogramBucket[] {
  // Comparator without subtraction: Infinity - Infinity is NaN.
  return buckets.sort((a, b) => (a.le === b.le ? 0 : a.le < b.le ? -1 : 1))
}

/**
 * The aggregate view of a family's series: a single series passes through
 * untouched; several merge by summing cumulative counts per `le` (the same
 * bound observed across series is one distribution, so the cumulatives add).
 * `sum`/`count` aggregate the same way, null while every series lacks them.
 */
function aggregateSeries(series: HistogramSeries[]): {
  buckets: HistogramBucket[]
  sum: number | null
  count: number | null
} {
  if (series.length === 0) return { buckets: [], sum: null, count: null }
  if (series.length === 1) {
    const s = series[0]
    return { buckets: s.buckets, sum: s.sum, count: s.count }
  }
  const byLe = new Map<number, number>()
  let sum: number | null = null
  let count: number | null = null
  for (const s of series) {
    for (const b of s.buckets) byLe.set(b.le, (byLe.get(b.le) ?? 0) + b.cumulative)
    if (s.sum !== null) sum = (sum ?? 0) + s.sum
    if (s.count !== null) count = (count ?? 0) + s.count
  }
  const buckets = [...byLe.entries()]
    .map(([le, cumulative]) => ({ le, cumulative }))
    .sort((a, b) => (a.le === b.le ? 0 : a.le < b.le ? -1 : 1))
  return { buckets, sum, count }
}

function fold(
  series: Map<string, MetricSample[]>,
  types: Map<string, string>,
  help: Map<string, string>,
): MetricFamily[] {
  const families: MetricFamily[] = []
  const byName = new Map<string, MetricFamily>()
  // Labeled histograms: a HistogramVec emits `_bucket`/`_sum`/`_count` lines
  // per label combination, so the parts are grouped by family name → label
  // set before becoming a family (merging them blindly interleaved the
  // duplicates and read the first series' sum/count for the whole family).
  const rawSeries = new Map<string, Map<string, RawHistSeries>>()

  const family = (name: string): MetricFamily => {
    let f = byName.get(name)
    if (!f) {
      const t = types.get(name)
      f = {
        name,
        help: help.get(name) ?? '',
        type: t === 'counter' || t === 'gauge' || t === 'histogram' ? t : 'untyped',
        samples: [],
        buckets: [],
        sum: null,
        count: null,
        series: [],
        labelKeys: [],
      }
      byName.set(name, f)
      families.push(f)
    }
    return f
  }
  const histSeries = (name: string, labels: Record<string, string>): RawHistSeries => {
    let byKey = rawSeries.get(name)
    if (!byKey) {
      byKey = new Map()
      rawSeries.set(name, byKey)
    }
    const key = seriesKey(labels)
    let s = byKey.get(key)
    if (!s) {
      s = { labels, buckets: [], sum: null, count: null }
      byKey.set(key, s)
    }
    return s
  }

  for (const [name, samples] of series) {
    if (name.endsWith(CREATED)) continue
    if (name.endsWith(BUCKET)) {
      const base = name.slice(0, -BUCKET.length)
      family(base).type = 'histogram'
      for (const s of samples) {
        const le = s.labels.le !== undefined ? parseValue(s.labels.le) : NaN
        if (Number.isNaN(le)) continue
        histSeries(base, withoutLe(s.labels)).buckets.push({ le, cumulative: s.value })
      }
      continue
    }
    if (name.endsWith(SUM)) {
      const base = name.slice(0, -SUM.length)
      family(base)
      for (const s of samples) {
        const hs = histSeries(base, s.labels)
        if (hs.sum === null) hs.sum = s.value
      }
      continue
    }
    if (name.endsWith(COUNT)) {
      const base = name.slice(0, -COUNT.length)
      family(base)
      for (const s of samples) {
        const hs = histSeries(base, s.labels)
        if (hs.count === null) hs.count = s.value
      }
      continue
    }
    family(name).samples.push(...samples)
  }

  for (const f of families) {
    const raw = rawSeries.get(f.name)
    if (raw && raw.size > 0) {
      const list = [...raw.values()].map((s) => ({ ...s, buckets: sortBuckets(s.buckets) }))
      f.series = list
      const agg = aggregateSeries(list)
      f.buckets = agg.buckets
      f.sum = agg.sum
      f.count = agg.count
    }
    const keys: string[] = []
    for (const s of f.samples) {
      for (const k of Object.keys(s.labels)) if (!keys.includes(k)) keys.push(k)
    }
    f.labelKeys = keys
  }
  return families
}

/**
 * Quantile estimate from cumulative buckets (linear interpolation inside the
 * bucket that contains the target rank — the standard approximation). A
 * target that lands in the open-ended +Inf bucket reports the largest finite
 * bound: the true value is only known to be above it.
 */
function percentileFromBuckets(
  buckets: HistogramBucket[],
  count: number | null,
  q: number,
): number | null {
  if (buckets.length === 0) return null
  const last = buckets[buckets.length - 1]
  const total = count ?? (Number.isFinite(last.le) ? last.cumulative : null)
  if (total === null || total <= 0) return null
  const target = q * total
  let prevLe = 0
  let prevCum = 0
  for (const b of buckets) {
    if (b.cumulative >= target) {
      if (!Number.isFinite(b.le)) {
        const finite = buckets.filter((x) => Number.isFinite(x.le))
        return finite.length > 0 ? finite[finite.length - 1].le : b.le
      }
      const span = b.cumulative - prevCum
      if (span <= 0) return b.le
      return prevLe + ((target - prevCum) / span) * (b.le - prevLe)
    }
    prevLe = Number.isFinite(b.le) ? b.le : prevLe
    prevCum = b.cumulative
  }
  return null
}

export function percentile(f: MetricFamily | undefined, q: number): number | null {
  if (!f) return null
  return percentileFromBuckets(f.buckets, f.count, q)
}

export interface HistogramStats {
  count: number
  avg: number | null
  p50: number | null
  p95: number | null
  p99: number | null
}

/** Count / mean / p50 / p95 / p99 of a histogram family, all null-safe. */
export function histogramStats(f: MetricFamily): HistogramStats {
  const last = f.buckets[f.buckets.length - 1]
  const count = f.count ?? (last && Number.isFinite(last.le) ? last.cumulative : 0)
  return {
    count,
    avg: f.sum !== null && count > 0 ? f.sum / count : null,
    p50: percentile(f, 0.5),
    p95: percentile(f, 0.95),
    p99: percentile(f, 0.99),
  }
}

/** Locale-grouped integer; non-finite values read as an en-dash. */
export function fmtInt(n: number): string {
  return Number.isFinite(n) ? n.toLocaleString('en-US') : '–'
}

/** Seconds → human duration: µs below 1 ms, ms below 1 s, s above. */
export function fmtDuration(seconds: number | null): string {
  if (seconds === null || !Number.isFinite(seconds)) return '–'
  if (seconds >= 1) return `${seconds.toFixed(2)} s`
  const ms = seconds * 1000
  if (ms >= 1) return `${ms.toFixed(1)} ms`
  return `${(seconds * 1e6).toFixed(0)} µs`
}

// ── Derived concern views ─────────────────────────────────────────────────
// The four questions an operator actually scans for, computed as pure
// functions over parsed families (metric definitions: src/ops.rs). The
// Metrics tab renders these directly instead of making the reader hunt
// through per-family series tables.

const HTTP_REQUESTS = 'janux_http_requests_total'
const HTTP_DURATION = 'janux_http_request_duration_seconds'
const RATE_LIMITED = 'janux_http_rate_limited_total'
const AUTH_ATTEMPTS = 'janux_auth_attempts_total'

function familyOf(families: MetricFamily[], name: string): MetricFamily | undefined {
  return families.find((f) => f.name === name)
}

export interface FailureRow {
  path: string
  method: string
  /** 4xx count. */
  c4: number
  /** 5xx count. */
  c5: number
  /** 2xx/3xx count. */
  ok: number
  /** Every status (status `0` — no response status recorded — counts here only). */
  total: number
  /** (4xx+5xx) as a share of `total`, in %; null when nothing was recorded. */
  failPct: number | null
}

/**
 * Per route×method failure aggregation from `janux_http_requests_total`:
 * the status label split into classes, sorted worst-first (5xx, then 4xx,
 * then volume). Rows with zero failures are the UI's to hide.
 */
export function failureRows(families: MetricFamily[]): FailureRow[] {
  const fam = familyOf(families, HTTP_REQUESTS)
  if (!fam) return []
  const byRoute = new Map<string, FailureRow>()
  for (const s of fam.samples) {
    const path = s.labels.path ?? '(unknown)'
    const method = s.labels.method ?? '(any)'
    const key = `${method} ${path}`
    let row = byRoute.get(key)
    if (!row) {
      row = { path, method, c4: 0, c5: 0, ok: 0, total: 0, failPct: null }
      byRoute.set(key, row)
    }
    const status = Number.parseInt(s.labels.status ?? '', 10)
    const cls = Number.isFinite(status) ? Math.floor(status / 100) : 0
    if (cls === 4) row.c4 += s.value
    else if (cls === 5) row.c5 += s.value
    else if (cls === 2 || cls === 3) row.ok += s.value
    row.total += s.value
  }
  const rows = [...byRoute.values()]
  for (const r of rows) {
    r.failPct = r.total > 0 ? ((r.c4 + r.c5) / r.total) * 100 : null
  }
  rows.sort((a, b) => b.c5 - a.c5 || b.c4 - a.c4 || b.total - a.total)
  return rows
}

export interface LatencyRow {
  labels: Record<string, string>
  path: string
  method: string
  count: number
  avg: number | null
  p50: number | null
  p95: number | null
  p99: number | null
}

/**
 * Per-series latency percentiles from the duration histogram — one row per
 * route×method (each label combination is its own bucket ladder), sorted
 * worst tail first. This replaces the raw bucket ladder as the actionable
 * "slow API" view.
 */
export function latencyRows(families: MetricFamily[]): LatencyRow[] {
  const fam = familyOf(families, HTTP_DURATION)
  if (!fam) return []
  const rows: LatencyRow[] = fam.series.map((s) => {
    const count = s.count ?? (s.buckets.length > 0 ? s.buckets[s.buckets.length - 1].cumulative : 0)
    return {
      labels: s.labels,
      path: s.labels.path ?? '(unknown)',
      method: s.labels.method ?? '(any)',
      count,
      avg: s.sum !== null && count > 0 ? s.sum / count : null,
      p50: percentileFromBuckets(s.buckets, count, 0.5),
      p95: percentileFromBuckets(s.buckets, count, 0.95),
      p99: percentileFromBuckets(s.buckets, count, 0.99),
    }
  })
  rows.sort(
    (a, b) =>
      (b.p99 ?? -1) - (a.p99 ?? -1) ||
      (b.p95 ?? -1) - (a.p95 ?? -1) ||
      b.count - a.count,
  )
  return rows
}

export interface RateLimitedRow {
  path: string
  count: number
}

/** 429 rejections per route — the rate limiters' log, already aggregated. */
export function rateLimitedRows(families: MetricFamily[]): RateLimitedRow[] {
  const fam = familyOf(families, RATE_LIMITED)
  if (!fam) return []
  return fam.samples
    .map((s) => ({ path: s.labels.path ?? '(unknown)', count: s.value }))
    .sort((a, b) => b.count - a.count)
}

export interface AuthAttemptRow {
  factor: string
  action: string
  ok: number
  fail: number
  /** fail as a share of ok+fail, in %; null when nothing was attempted. */
  failPct: number | null
}

/**
 * Passwordless factor attempts folded to factor×action with the ok/fail
 * split — verification failures are the brute-force / enumeration signal,
 * so rows sort by fail count.
 */
export function authAttemptRows(families: MetricFamily[]): AuthAttemptRow[] {
  const fam = familyOf(families, AUTH_ATTEMPTS)
  if (!fam) return []
  const byKey = new Map<string, AuthAttemptRow>()
  for (const s of fam.samples) {
    const factor = s.labels.factor ?? '(any)'
    const action = s.labels.action ?? '(any)'
    const key = `${factor}|${action}`
    let row = byKey.get(key)
    if (!row) {
      row = { factor, action, ok: 0, fail: 0, failPct: null }
      byKey.set(key, row)
    }
    if (s.labels.outcome === 'fail') row.fail += s.value
    else row.ok += s.value
  }
  const rows = [...byKey.values()]
  for (const r of rows) {
    const total = r.ok + r.fail
    r.failPct = total > 0 ? (r.fail / total) * 100 : null
  }
  rows.sort((a, b) => b.fail - a.fail || (b.failPct ?? 0) - (a.failPct ?? 0))
  return rows
}

export interface HeadlineStats {
  requests: number
  errors: number
  errorPct: number | null
  avgLatency: number | null
  p95Latency: number | null
  rateLimited: number
  authFail: number
  authTotal: number
}

/** The at-a-glance strip: one number per concern, over whatever exists. */
export function headlineStats(families: MetricFamily[]): HeadlineStats {
  const req = familyOf(families, HTTP_REQUESTS)
  const dur = familyOf(families, HTTP_DURATION)
  const rl = familyOf(families, RATE_LIMITED)
  const auth = familyOf(families, AUTH_ATTEMPTS)
  const requests = req ? req.samples.reduce((a, s) => a + s.value, 0) : 0
  const errors = req
    ? req.samples.reduce(
        (a, s) =>
          a + (s.labels.status?.startsWith('4') || s.labels.status?.startsWith('5') ? s.value : 0),
        0,
      )
    : 0
  const stats = dur ? histogramStats(dur) : null
  const authFail = auth
    ? auth.samples.reduce((a, s) => a + (s.labels.outcome === 'fail' ? s.value : 0), 0)
    : 0
  const authTotal = auth ? auth.samples.reduce((a, s) => a + s.value, 0) : 0
  return {
    requests,
    errors,
    errorPct: requests > 0 ? (errors / requests) * 100 : null,
    avgLatency: stats?.avg ?? null,
    p95Latency: stats?.p95 ?? null,
    rateLimited: rl ? rl.samples.reduce((a, s) => a + s.value, 0) : 0,
    authFail,
    authTotal,
  }
}

// ── Since-last-reload deltas ──────────────────────────────────────────────
// The exposition only carries cumulative-since-boot counters, so a time
// window would need backend retention; the cheap honest substitute is the
// diff between two scrapes of the same process. Counters and histogram
// components diff per label set, clamped at zero (a counter reset by a
// restart must not read negative); gauges are instantaneous and pass
// through as current values; a series that appeared since the previous
// scrape contributes its full value, one that vanished is dropped.

/**
 * Element-wise `curr - prev` of two parses of the same metric family set,
 * shaped identically to the input so every view consumes it unchanged.
 */
export function diffMetrics(prev: MetricFamily[], curr: MetricFamily[]): MetricFamily[] {
  const prevByName = new Map(prev.map((f) => [f.name, f]))
  const out: MetricFamily[] = []
  for (const f of curr) {
    const p = prevByName.get(f.name)
    if (!p || f.type === 'gauge') {
      // No baseline for this metric, or an instantaneous value: current as-is.
      out.push(f)
      continue
    }
    if (f.series.length > 0) {
      const prevSeries = new Map(p.series.map((s) => [seriesKey(s.labels), s]))
      const series: HistogramSeries[] = f.series.map((s) => {
        const ps = prevSeries.get(seriesKey(s.labels))
        return {
          labels: s.labels,
          buckets: s.buckets.map((b) => ({
            le: b.le,
            cumulative: ps
              ? Math.max(
                  0,
                  b.cumulative - (ps.buckets.find((pb) => pb.le === b.le)?.cumulative ?? 0),
                )
              : b.cumulative,
          })),
          sum:
            s.sum === null
              ? null
              : ps
                ? Math.max(0, s.sum - (ps.sum ?? 0))
                : s.sum,
          count:
            s.count === null ? null : ps ? Math.max(0, s.count - (ps.count ?? 0)) : s.count,
        }
      })
      const agg = aggregateSeries(series)
      out.push({ ...f, series, buckets: agg.buckets, sum: agg.sum, count: agg.count })
      continue
    }
    const prevByKey = new Map(p.samples.map((s) => [seriesKey(s.labels), s.value]))
    out.push({
      ...f,
      samples: f.samples.map((s) => {
        const pv = prevByKey.get(seriesKey(s.labels))
        return { labels: s.labels, value: pv === undefined ? s.value : Math.max(0, s.value - pv) }
      }),
    })
  }
  return out
}