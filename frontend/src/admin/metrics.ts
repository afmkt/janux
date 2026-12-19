// Client-side reader for the Prometheus text exposition format (0.0.4) —
// the format `GET /api/v1/admin/metrics` serves (src/ops.rs). The admin
// console used to dump that text verbatim: one line per series, one line
// per histogram bucket, one line per label combination — a wall no operator
// can scan. This module folds the text into metric *families* (histogram
// `_bucket`/`_sum`/`_count` parts merged back under their base name, prometheus
// crate semantics) plus the small formatting/percentile helpers the Metrics
// tab renders with. Pure functions, no React — unit-tested in metrics.test.ts.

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

export interface MetricFamily {
  name: string
  help: string
  type: MetricType
  /** Direct samples (counter / gauge / untyped). Empty for histograms. */
  samples: MetricSample[]
  /** Histogram buckets sorted by `le` ascending; the last is +Inf. */
  buckets: HistogramBucket[]
  sum: number | null
  count: number | null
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

function fold(
  series: Map<string, MetricSample[]>,
  types: Map<string, string>,
  help: Map<string, string>,
): MetricFamily[] {
  const families: MetricFamily[] = []
  const byName = new Map<string, MetricFamily>()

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
        labelKeys: [],
      }
      byName.set(name, f)
      families.push(f)
    }
    return f
  }

  for (const [name, samples] of series) {
    if (name.endsWith(CREATED)) continue
    if (name.endsWith(BUCKET)) {
      const f = family(name.slice(0, -BUCKET.length))
      f.type = 'histogram'
      for (const s of samples) {
        const le = s.labels.le !== undefined ? parseValue(s.labels.le) : NaN
        if (Number.isNaN(le)) continue
        f.buckets.push({ le, cumulative: s.value })
      }
      continue
    }
    if (name.endsWith(SUM)) {
      family(name.slice(0, -SUM.length)).sum = samples[0]?.value ?? null
      continue
    }
    if (name.endsWith(COUNT)) {
      family(name.slice(0, -COUNT.length)).count = samples[0]?.value ?? null
      continue
    }
    family(name).samples.push(...samples)
  }

  for (const f of families) {
    if (f.buckets.length > 0) {
      // Comparator without subtraction: Infinity - Infinity is NaN.
      f.buckets.sort((a, b) => (a.le === b.le ? 0 : a.le < b.le ? -1 : 1))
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
export function percentile(f: MetricFamily | undefined, q: number): number | null {
  if (!f || f.buckets.length === 0) return null
  const last = f.buckets[f.buckets.length - 1]
  const total = f.count ?? (Number.isFinite(last.le) ? last.cumulative : null)
  if (total === null || total <= 0) return null
  const target = q * total
  let prevLe = 0
  let prevCum = 0
  for (const b of f.buckets) {
    if (b.cumulative >= target) {
      if (!Number.isFinite(b.le)) {
        const finite = f.buckets.filter((x) => Number.isFinite(x.le))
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