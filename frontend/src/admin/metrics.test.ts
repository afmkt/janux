import { describe, expect, it } from 'vitest'
// Vite inlines the fixture as a string at build/test time (?raw) — no fs,
// no node types needed in the app tsconfig.
import expositionFixture from './fixtures/prometheus-exposition.txt?raw'
import {
  fmtDuration,
  fmtInt,
  histogramStats,
  parsePrometheus,
  percentile,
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