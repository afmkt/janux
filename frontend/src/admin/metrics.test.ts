import { describe, expect, it } from 'vitest'
// Vite inlines the fixture as a string at build/test time (?raw) — no fs,
// no node types needed in the app tsconfig.
import expositionFixture from './fixtures/prometheus-exposition.txt?raw'
import {
  authAttemptRows,
  diffMetrics,
  failureRows,
  fmtDuration,
  fmtInt,
  headlineStats,
  histogramStats,
  latencyRows,
  parsePrometheus,
  percentile,
  rateLimitedRows,
  type MetricFamily,
} from './metrics'

// A realistic slice of what `GET /api/v1/admin/metrics` serves: a counter
// with label combinations, a histogram with buckets/sum/count, a gauge, and
// the HELP/TYPE comment lines the prometheus crate emits around each.
const EXPOSITION = [
  '# HELP janux_http_requests_total HTTP requests by normalized route, method and status code',
  '# TYPE janux_http_requests_total counter',
  'janux_http_requests_total{method="GET",path="/api/v1/healthy",status="200"} 42',
  'janux_http_requests_total{method="POST",path="/token",status="400"} 7',
  '# HELP janux_http_request_duration_seconds HTTP request latency',
  '# TYPE janux_http_request_duration_seconds histogram',
  'janux_http_request_duration_seconds_bucket{le="0.005",method="GET",path="/token"} 10',
  'janux_http_request_duration_seconds_bucket{le="0.01",method="GET",path="/token"} 25',
  'janux_http_request_duration_seconds_bucket{le="+Inf",method="GET",path="/token"} 30',
  'janux_http_request_duration_seconds_sum{method="GET",path="/token"} 1.5',
  'janux_http_request_duration_seconds_count{method="GET",path="/token"} 30',
  '# HELP janux_tenants_loaded Tenants currently loaded in this process',
  '# TYPE janux_tenants_loaded gauge',
  'janux_tenants_loaded 3',
].join('\n')

function byName(families: MetricFamily[], name: string): MetricFamily {
  const f = families.find((x) => x.name === name)
  if (!f) throw new Error(`family ${name} missing; got ${families.map((x) => x.name).join(', ')}`)
  return f
}

describe('parsePrometheus', () => {
  it('reads counters with their label sets and the HELP text', () => {
    const families = parsePrometheus(EXPOSITION)
    const counter = byName(families, 'janux_http_requests_total')
    expect(counter.type).toBe('counter')
    expect(counter.help).toBe('HTTP requests by normalized route, method and status code')
    expect(counter.samples).toEqual([
      { labels: { method: 'GET', path: '/api/v1/healthy', status: '200' }, value: 42 },
      { labels: { method: 'POST', path: '/token', status: '400' }, value: 7 },
    ])
    // labelKeys is the union in first-seen order — the table's columns.
    expect(counter.labelKeys).toEqual(['method', 'path', 'status'])
  })

  it('folds _bucket/_sum/_count into one histogram family', () => {
    const families = parsePrometheus(EXPOSITION)
    const hist = byName(families, 'janux_http_request_duration_seconds')
    expect(hist.type).toBe('histogram')
    expect(hist.buckets).toEqual([
      { le: 0.005, cumulative: 10 },
      { le: 0.01, cumulative: 25 },
      { le: Infinity, cumulative: 30 },
    ])
    expect(hist.sum).toBe(1.5)
    expect(hist.count).toBe(30)
    // The component names never surface as families of their own.
    expect(families.some((f) => f.name.endsWith('_bucket') || f.name.endsWith('_sum'))).toBe(false)
  })

  it('reads gauges and untyped metrics', () => {
    const families = parsePrometheus(EXPOSITION)
    expect(byName(families, 'janux_tenants_loaded').samples[0]?.value).toBe(3)
    const untyped = parsePrometheus('weird_metric 1.5\n')
    expect(byName(untyped, 'weird_metric').type).toBe('untyped')
  })

  it('sorts buckets even when they arrive out of order', () => {
    const text = [
      'h_bucket{le="+Inf"} 3',
      'h_bucket{le="1"} 2',
      'h_bucket{le="0.1"} 1',
      '# TYPE h histogram',
      'h_count 3',
    ].join('\n')
    expect(byName(parsePrometheus(text), 'h').buckets.map((b) => b.le)).toEqual([0.1, 1, Infinity])
  })

  it('skips malformed lines instead of throwing', () => {
    const text = [
      'garbage without a value',
      'nan_metric NaN',
      '',
      '# only a comment',
      'janux_tenants_loaded 3',
    ].join('\n')
    const families = parsePrometheus(text)
    expect(families).toHaveLength(1)
    expect(families[0]?.name).toBe('janux_tenants_loaded')
  })

  it('handles an empty exposition', () => {
    expect(parsePrometheus('')).toEqual([])
    expect(parsePrometheus('# HELP x y\n# TYPE x counter\n')).toEqual([])
  })
})

describe('percentile', () => {
  const hist = (): MetricFamily => byName(parsePrometheus(EXPOSITION), 'janux_http_request_duration_seconds')

  it('interpolates inside the bucket holding the target rank', () => {
    // 30 observations; p50 target = 15 → inside (0.005, 0.01] which holds
    // observations 11..25 → 0.005 + (15-10)/(25-10) * 0.005 = 0.006666…
    expect(percentile(hist(), 0.5)).toBeCloseTo(0.005 + (5 / 15) * 0.005, 10)
  })

  it('reports the largest finite bound for a +Inf-bucket target', () => {
    // p99 target = 29.7 lands in the +Inf bucket (26..30): all we know is
    // "above the last finite bound".
    expect(percentile(hist(), 0.99)).toBe(0.01)
  })

  it('is null for non-histograms and empty histograms', () => {
    expect(percentile(byName(parsePrometheus(EXPOSITION), 'janux_tenants_loaded'), 0.5)).toBeNull()
    expect(percentile(undefined, 0.5)).toBeNull()
    expect(percentile(byName(parsePrometheus('h_count 0\nh_bucket{le="+Inf"} 0\n'), 'h'), 0.5)).toBeNull()
  })
})

describe('histogramStats', () => {
  it('derives count, mean and quantiles', () => {
    const s = histogramStats(byName(parsePrometheus(EXPOSITION), 'janux_http_request_duration_seconds'))
    expect(s.count).toBe(30)
    expect(s.avg).toBeCloseTo(0.05, 10)
    expect(s.p95).toBeCloseTo(0.01, 10) // target 28.5 → +Inf bucket → 0.01
  })

  it('degrades to nulls without buckets', () => {
    const s = histogramStats(byName(parsePrometheus(EXPOSITION), 'janux_tenants_loaded'))
    expect(s).toEqual({ count: 0, avg: null, p50: null, p95: null, p99: null })
  })
})

describe('formatters', () => {
  it('fmtInt groups thousands and dashes non-finite', () => {
    expect(fmtInt(1234567)).toBe('1,234,567')
    expect(fmtInt(Infinity)).toBe('–')
  })

  it('fmtDuration scales across µs / ms / s', () => {
    expect(fmtDuration(null)).toBe('–')
    expect(fmtDuration(0.00012)).toBe('120 µs')
    expect(fmtDuration(0.042)).toBe('42.0 ms')
    expect(fmtDuration(2.5)).toBe('2.50 s')
  })
})

// Pins the parser to GENUINE output of the prometheus 0.13 TextEncoder —
// fixtures/prometheus-exposition.txt was produced by registering the exact
// metric definitions of src/ops.rs and observing values through them. The
// real encoder places `le` LAST in a histogram's label set and emits default
// buckets for HTTP_DURATION / the custom ladder for TENANT_GUARD_WAIT; a
// format change in the crate (or in ops.rs metric shapes) fails here.
describe('real exposition fixture (prometheus 0.13 TextEncoder)', () => {
  const families = parsePrometheus(expositionFixture)

  it('parses every family the registry serves', () => {
    expect(families.map((f) => f.name).sort()).toEqual([
      'janux_auth_attempts_total',
      'janux_http_request_duration_seconds',
      'janux_http_requests_total',
      'janux_revocation_records_stored',
      'janux_tenant_guard_wait_seconds',
      'janux_tenants_loaded',
      'janux_tokens_issued_total',
      'janux_tokens_revoked_total',
    ])
  })

  it('reads labeled counters with le-free label sets', () => {
    const req = byName(families, 'janux_http_requests_total')
    expect(req.type).toBe('counter')
    expect(req.samples).toHaveLength(3)
    // {method, path, status} in the encoder's alphabetical order.
    expect(req.labelKeys).toEqual(['method', 'path', 'status'])
    const token400 = req.samples.find((s) => s.labels.path === '/token')
    expect(token400?.value).toBe(2)
  })

  it('folds real histogram output: le last in the label set, default buckets', () => {
    const h = byName(families, 'janux_http_request_duration_seconds')
    expect(h.type).toBe('histogram')
    // 7 observations across the default ladder; +Inf closes at the count.
    expect(h.count).toBe(7)
    expect(h.buckets.at(-1)).toEqual({ le: Infinity, cumulative: 7 })
    expect(h.buckets.map((b) => b.le)).toEqual([
      0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, Infinity,
    ])
    expect(h.sum).toBeCloseTo(2.056, 10)
    const s = histogramStats(h)
    expect(s.avg).toBeCloseTo(2.056 / 7, 10)
    // p95 target 6.65 lands in the le=2.5 bucket (cum 7 ≥ 6.65, prev 6).
    expect(s.p95).toBeCloseTo(1 + ((6.65 - 6) / 1) * 1.5, 10)
  })

  it('parses label-less histograms (the tenant guard ladder)', () => {
    const g = byName(families, 'janux_tenant_guard_wait_seconds')
    expect(g.type).toBe('histogram')
    expect(g.count).toBe(5)
    expect(g.buckets[0]).toEqual({ le: 0.0001, cumulative: 1 })
    expect(g.buckets.at(-1)).toEqual({ le: Infinity, cumulative: 5 })
    expect(g.labelKeys).toEqual([])
  })

  it('reads plain counters and gauges', () => {
    expect(byName(families, 'janux_tokens_revoked_total').samples[0]?.value).toBe(1)
    expect(byName(families, 'janux_tenants_loaded').samples[0]?.value).toBe(2)
    expect(byName(families, 'janux_revocation_records_stored').samples[0]?.value).toBe(5)
    const issued = byName(families, 'janux_tokens_issued_total')
    expect(issued.samples.reduce((a, s) => a + s.value, 0)).toBe(3)
  })
})

// ── Labeled (multi-series) histograms ────────────────────────────────────────
// A HistogramVec (HTTP latency is one series per route×method) emits one
// bucket ladder + sum + count per label combination. Merging them blindly
// interleaved duplicate `le` rows and read the FIRST series' sum/count for
// the whole family — the parser now keeps the series apart and aggregates
// the family level by summing cumulatives per `le`.

describe('labeled histograms keep their series', () => {
  const MULTI = [
    '# TYPE h histogram',
    'h_bucket{method="GET",path="/a",le="0.1"} 5',
    'h_bucket{method="GET",path="/a",le="+Inf"} 10',
    'h_sum{method="GET",path="/a"} 1.0',
    'h_count{method="GET",path="/a"} 10',
    'h_bucket{method="POST",path="/b",le="0.1"} 3',
    'h_bucket{method="POST",path="/b",le="+Inf"} 4',
    'h_sum{method="POST",path="/b"} 2.0',
    'h_count{method="POST",path="/b"} 4',
  ].join('\n')

  it('groups bucket ladders per label set', () => {
    const h = byName(parsePrometheus(MULTI), 'h')
    expect(h.series).toHaveLength(2)
    const a = h.series.find((s) => s.labels.path === '/a')
    const b = h.series.find((s) => s.labels.path === '/b')
    expect(a?.labels).toEqual({ method: 'GET', path: '/a' })
    expect(a?.buckets).toEqual([
      { le: 0.1, cumulative: 5 },
      { le: Infinity, cumulative: 10 },
    ])
    expect(a?.sum).toBe(1.0)
    expect(a?.count).toBe(10)
    expect(b?.count).toBe(4)
  })

  it('aggregates the family level by summing cumulatives per le', () => {
    const h = byName(parsePrometheus(MULTI), 'h')
    expect(h.buckets).toEqual([
      { le: 0.1, cumulative: 8 },
      { le: Infinity, cumulative: 14 },
    ])
    expect(h.sum).toBeCloseTo(3.0, 10)
    expect(h.count).toBe(14)
  })
})

// ── Concern selectors ────────────────────────────────────────────────────────
// Realistic output of the src/ops.rs registry: the four concerns (failed
// APIs, slow APIs, rate-limit violations, auth attempts) read off one
// exposition.

const OPS = [
  '# HELP janux_http_requests_total HTTP requests by normalized route, method and status code',
  '# TYPE janux_http_requests_total counter',
  'janux_http_requests_total{method="GET",path="/api/v1/healthy",status="200"} 100',
  'janux_http_requests_total{method="GET",path="/token",status="200"} 9',
  'janux_http_requests_total{method="POST",path="/token",status="400"} 4',
  'janux_http_requests_total{method="POST",path="/token",status="500"} 1',
  '# TYPE janux_http_request_duration_seconds histogram',
  'janux_http_request_duration_seconds_bucket{method="POST",path="/token",le="0.5"} 13',
  'janux_http_request_duration_seconds_bucket{method="POST",path="/token",le="+Inf"} 14',
  'janux_http_request_duration_seconds_sum{method="POST",path="/token"} 7',
  'janux_http_request_duration_seconds_count{method="POST",path="/token"} 14',
  '# TYPE janux_http_rate_limited_total counter',
  'janux_http_rate_limited_total{path="/api/v1/auth/email/request"} 3',
  '# TYPE janux_auth_attempts_total counter',
  'janux_auth_attempts_total{action="request",factor="email",outcome="ok"} 2',
  'janux_auth_attempts_total{action="verify",factor="email",outcome="fail"} 5',
].join('\n')

describe('concern selectors', () => {
  const families = parsePrometheus(OPS)

  it('failureRows splits status classes and sorts 5xx first', () => {
    const rows = failureRows(families)
    expect(rows[0]).toMatchObject({ path: '/token', method: 'POST', c4: 4, c5: 1, total: 5 })
    expect(rows[0]?.failPct).toBeCloseTo(100, 10)
    const healthy = rows.find((r) => r.path === '/api/v1/healthy')
    expect(healthy).toMatchObject({ c4: 0, c5: 0, ok: 100, failPct: 0 })
  })

  it('latencyRows reads per-series percentiles', () => {
    const rows = latencyRows(families)
    expect(rows).toHaveLength(1)
    expect(rows[0]).toMatchObject({ path: '/token', method: 'POST', count: 14 })
    expect(rows[0]?.avg).toBeCloseTo(0.5, 10)
    // p95 target 13.3 and p99 13.86 land in the +Inf bucket (prev cum 13 <
    // target ≤ 14): all we know is "above the last finite bound" = 0.5.
    expect(rows[0]?.p95).toBe(0.5)
    expect(rows[0]?.p99).toBe(0.5)
  })

  it('rateLimitedRows and authAttemptRows aggregate by label', () => {
    expect(rateLimitedRows(families)).toEqual([
      { path: '/api/v1/auth/email/request', count: 3 },
    ])
    const rows = authAttemptRows(families)
    expect(rows[0]).toMatchObject({ factor: 'email', action: 'verify', fail: 5, ok: 0 })
    expect(rows[0]?.failPct).toBeCloseTo(100, 10)
    const req = rows.find((r) => r.action === 'request')
    expect(req).toMatchObject({ ok: 2, fail: 0, failPct: 0 })
  })

  it('headlineStats rolls the strip up', () => {
    const h = headlineStats(families)
    expect(h.requests).toBe(114)
    expect(h.errors).toBe(5)
    expect(h.errorPct).toBeCloseTo((5 / 114) * 100, 10)
    expect(h.p95Latency).toBe(0.5)
    expect(h.rateLimited).toBe(3)
    expect(h.authFail).toBe(5)
    expect(h.authTotal).toBe(7)
  })
})

// ── Since-last-reload deltas ─────────────────────────────────────────────────

describe('diffMetrics', () => {
  const boot = parsePrometheus(
    [
      '# TYPE janux_http_requests_total counter',
      'janux_http_requests_total{method="GET",path="/a",status="200"} 10',
      'janux_http_requests_total{method="GET",path="/b",status="200"} 5',
      '# TYPE g gauge',
      'g 7',
      '# TYPE h histogram',
      'h_bucket{path="/a",le="0.1"} 3',
      'h_bucket{path="/a",le="+Inf"} 6',
      'h_sum{path="/a"} 1.5',
      'h_count{path="/a"} 6',
      'h_bucket{path="/gone",le="+Inf"} 2',
      'h_count{path="/gone"} 2',
    ].join('\n'),
  )
  const later = parsePrometheus(
    [
      '# TYPE janux_http_requests_total counter',
      'janux_http_requests_total{method="GET",path="/a",status="200"} 25',
      'janux_http_requests_total{method="GET",path="/new",status="500"} 3',
      '# TYPE g gauge',
      'g 9',
      '# TYPE h histogram',
      'h_bucket{path="/a",le="0.1"} 5',
      'h_bucket{path="/a",le="+Inf"} 10',
      'h_sum{path="/a"} 4.0',
      'h_count{path="/a"} 10',
    ].join('\n'),
  )

  it('diffs counters per label set and passes gauges through', () => {
    const d = diffMetrics(boot, later)
    const req = byName(d, 'janux_http_requests_total')
    const a = req.samples.find((s) => s.labels.path === '/a')
    expect(a?.value).toBe(15) // 25 - 10
    const nw = req.samples.find((s) => s.labels.path === '/new')
    expect(nw?.value).toBe(3) // no baseline → full value
    expect(byName(d, 'g').samples[0]?.value).toBe(9) // instantaneous gauge
  })

  it('diffs histogram ladders per series and drops vanished ones', () => {
    const d = byName(diffMetrics(boot, later), 'h')
    expect(d.series.map((s) => s.labels.path)).toEqual(['/a'])
    const a = d.series[0]
    expect(a?.buckets).toEqual([
      { le: 0.1, cumulative: 2 }, // 5 - 3
      { le: Infinity, cumulative: 4 }, // 10 - 6
    ])
    expect(a?.sum).toBeCloseTo(2.5, 10) // 4.0 - 1.5
    expect(a?.count).toBe(4) // 10 - 6
    expect(d.count).toBe(4)
  })

  it('clamps a restarted counter instead of going negative', () => {
    const before = parsePrometheus('x_total{a="1"} 100\n')
    const after = parsePrometheus('x_total{a="1"} 3\n')
    const d = diffMetrics(before, after)
    expect(d[0]?.samples[0]?.value).toBe(0)
  })
})