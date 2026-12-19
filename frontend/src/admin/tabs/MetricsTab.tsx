import { Fragment, useCallback, useMemo, useRef, useState, type ReactNode } from 'react'
import {
  Accordion,
  Button,
  Group,
  Paper,
  Progress,
  SegmentedControl,
  Stack,
  Switch,
  Table,
  Text,
  TextInput,
} from '@mantine/core'
import { openapiOpsMetrics } from '../../api'
import { ErrorAlert } from '../ErrorAlert'
import { useApi, useMount } from '../common'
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
  type HistogramBucket,
  type MetricFamily,
} from '../metrics'

// G-163: the admin-gated Prometheus metrics endpoint had no view. The first
// view dumped the raw exposition text; the second parsed it into families but
// still organized the page BY METRIC FAMILY — an operator scanning for "what
// failed", "what is slow", "what got rate-limited" or "what failed
// authentication" had to hunt through route×method×status tables. This view
// is organized by those four concerns instead: a headline strip (one number
// per concern), four focused cards with the filtering an operator needs
// (route search, zero-row toggle), and the full family view kept one click
// away in a collapsed accordion. Counters are cumulative-since-boot, so a
// "Since last reload" basis diffs the previous scrape (client-side) instead
// of pretending to offer time windows. The raw text stays one click away.

// How many rows a table shows before collapsing behind "Show all".
const VISIBLE_ROWS = 12

// Display grouping of the janux metric names (src/ops.rs) for the
// all-families view. Unknown future metrics land in "Other" rather than
// disappearing.
const GROUPS: { title: string; match: (name: string) => boolean }[] = [
  { title: 'HTTP traffic', match: (n) => n.startsWith('janux_http_') },
  { title: 'Authentication', match: (n) => n.startsWith('janux_auth_') },
  {
    title: 'Tokens & revocation',
    match: (n) => n.startsWith('janux_tokens_') || n.startsWith('janux_revocation'),
  },
  { title: 'Tenancy', match: (n) => n.startsWith('janux_tenant') },
]

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <Paper withBorder radius="sm" p="sm">
      <Text size="xs" c="dimmed">
        {label}
      </Text>
      <Text fw={600}>{value}</Text>
    </Paper>
  )
}

/** Case-insensitive route-substring match shared by the API concern cards. */
function routeMatches(path: string, filter: string): boolean {
  const f = filter.trim().toLowerCase()
  return f === '' || path.toLowerCase().includes(f)
}

function pct(n: number | null): string {
  return n === null ? '–' : `${n.toFixed(1)}%`
}

// ── Headline strip ──────────────────────────────────────────────────────────

// One tile per concern, computed over whichever families exist: request
// volume + error share, tail latency, 429s, authentication failures.
function HeadlineStrip({ families }: { families: MetricFamily[] }) {
  const h = headlineStats(families)
  const tiles: { label: string; value: string }[] = [
    { label: 'Requests', value: fmtInt(h.requests) },
    {
      label: 'Errors (4xx/5xx)',
      value: h.errorPct === null ? fmtInt(h.errors) : `${fmtInt(h.errors)} (${pct(h.errorPct)})`,
    },
    { label: 'p95 latency', value: fmtDuration(h.p95Latency) },
    { label: 'Rate-limited (429)', value: fmtInt(h.rateLimited) },
    {
      label: 'Auth failures',
      value:
        h.authTotal > 0
          ? `${fmtInt(h.authFail)} (${pct((h.authFail / h.authTotal) * 100)})`
          : fmtInt(h.authFail),
    },
  ]
  return (
    <Group gap="sm" wrap="wrap">
      {tiles.map((t) => (
        <Stat key={t.label} label={t.label} value={t.value} />
      ))}
    </Group>
  )
}

// ── The four concern cards ──────────────────────────────────────────────────

function Card({
  title,
  subtitle,
  children,
}: {
  title: string
  subtitle: string
  children: ReactNode
}) {
  return (
    <Paper withBorder radius="sm" p="md">
      <Stack gap="sm">
        <Group gap="sm" wrap="wrap">
          <Text fw={600}>{title}</Text>
          <Text size="xs" c="dimmed">
            {subtitle}
          </Text>
        </Group>
        {children}
      </Stack>
    </Paper>
  )
}

/** Failed APIs: 4xx/5xx per route×method, worst first (5xx leads). */
function FailedApisCard({
  families,
  routeFilter,
  showZeros,
}: {
  families: MetricFamily[]
  routeFilter: string
  showZeros: boolean
}) {
  const [expanded, setExpanded] = useState(false)
  const rows = failureRows(families).filter(
    (r) => (r.c4 + r.c5 > 0 || showZeros) && routeMatches(r.path, routeFilter),
  )
  const visible = expanded ? rows : rows.slice(0, VISIBLE_ROWS)
  return (
    <Card title="Failed APIs" subtitle="4xx/5xx responses per route, worst first">
      {rows.length === 0 ? (
        <Text size="sm" c="dimmed">
          No failed requests recorded.
        </Text>
      ) : (
        <Stack gap="xs">
          <Table striped>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Route</Table.Th>
                <Table.Th>Method</Table.Th>
                <Table.Th ta="right">4xx</Table.Th>
                <Table.Th ta="right">5xx</Table.Th>
                <Table.Th ta="right">Requests</Table.Th>
                <Table.Th ta="right">Fail %</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {visible.map((r) => (
                <Table.Tr key={`${r.method} ${r.path}`}>
                  <Table.Td>
                    <Text size="xs" ff="monospace">
                      {r.path}
                    </Text>
                  </Table.Td>
                  <Table.Td>{r.method}</Table.Td>
                  <Table.Td ta="right">{fmtInt(r.c4)}</Table.Td>
                  <Table.Td ta="right" c={r.c5 > 0 ? 'red' : undefined}>
                    {fmtInt(r.c5)}
                  </Table.Td>
                  <Table.Td ta="right">{fmtInt(r.total)}</Table.Td>
                  <Table.Td ta="right">{pct(r.failPct)}</Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
          {rows.length > VISIBLE_ROWS && (
            <Button size="xs" variant="subtle" onClick={() => setExpanded((e) => !e)}>
              {expanded ? `Show top ${VISIBLE_ROWS}` : `Show all ${rows.length} routes`}
            </Button>
          )}
        </Stack>
      )}
    </Card>
  )
}

/** Slow APIs: per-route latency percentiles, worst tail first. */
function SlowApisCard({
  families,
  routeFilter,
  showZeros,
}: {
  families: MetricFamily[]
  routeFilter: string
  showZeros: boolean
}) {
  const [expanded, setExpanded] = useState(false)
  const rows = latencyRows(families).filter(
    (r) => (r.count > 0 || showZeros) && routeMatches(r.path, routeFilter),
  )
  const visible = expanded ? rows : rows.slice(0, VISIBLE_ROWS)
  return (
    <Card title="Slow APIs" subtitle="Per-route latency percentiles, worst tail first">
      {rows.length === 0 ? (
        <Text size="sm" c="dimmed">
          No request latency recorded.
        </Text>
      ) : (
        <Stack gap="xs">
          <Table striped>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Route</Table.Th>
                <Table.Th>Method</Table.Th>
                <Table.Th ta="right">Count</Table.Th>
                <Table.Th ta="right">Avg</Table.Th>
                <Table.Th ta="right">p50</Table.Th>
                <Table.Th ta="right">p95</Table.Th>
                <Table.Th ta="right">p99</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {visible.map((r) => (
                <Table.Tr key={`${r.method} ${r.path}`}>
                  <Table.Td>
                    <Text size="xs" ff="monospace">
                      {r.path}
                    </Text>
                  </Table.Td>
                  <Table.Td>{r.method}</Table.Td>
                  <Table.Td ta="right">{fmtInt(r.count)}</Table.Td>
                  <Table.Td ta="right">{fmtDuration(r.avg)}</Table.Td>
                  <Table.Td ta="right">{fmtDuration(r.p50)}</Table.Td>
                  <Table.Td ta="right">{fmtDuration(r.p95)}</Table.Td>
                  <Table.Td ta="right">{fmtDuration(r.p99)}</Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
          {rows.length > VISIBLE_ROWS && (
            <Button size="xs" variant="subtle" onClick={() => setExpanded((e) => !e)}>
              {expanded ? `Show top ${VISIBLE_ROWS}` : `Show all ${rows.length} routes`}
            </Button>
          )}
        </Stack>
      )}
    </Card>
  )
}

/** Security violations: the rate limiters' 429 log, per route. */
function ViolationsCard({
  families,
  routeFilter,
}: {
  families: MetricFamily[]
  routeFilter: string
}) {
  const rows = rateLimitedRows(families).filter((r) => routeMatches(r.path, routeFilter))
  const total = rows.reduce((a, r) => a + r.count, 0)
  return (
    <Card
      title="Security violations"
      subtitle={`Rate-limited requests (429) — ${fmtInt(total)} total`}
    >
      {rows.length === 0 ? (
        <Text size="sm" c="dimmed">
          No rate-limited requests recorded.
        </Text>
      ) : (
        <Table striped>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>Route</Table.Th>
              <Table.Th ta="right">429s</Table.Th>
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {rows.map((r) => (
              <Table.Tr key={r.path}>
                <Table.Td>
                  <Text size="xs" ff="monospace">
                    {r.path}
                  </Text>
                </Table.Td>
                <Table.Td ta="right">{fmtInt(r.count)}</Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      )}
    </Card>
  )
}

/** Security attempts: passwordless factor ok/fail split — verification
 * failures are the brute-force / enumeration signal. */
function AttemptsCard({ families }: { families: MetricFamily[] }) {
  const rows = authAttemptRows(families)
  return (
    <Card title="Security attempts" subtitle="Sign-in factor attempts by outcome, most failures first">
      {rows.length === 0 ? (
        <Text size="sm" c="dimmed">
          No authentication attempts recorded.
        </Text>
      ) : (
        <Table striped>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>Factor</Table.Th>
              <Table.Th>Action</Table.Th>
              <Table.Th ta="right">OK</Table.Th>
              <Table.Th ta="right">Failed</Table.Th>
              <Table.Th ta="right">Fail %</Table.Th>
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {rows.map((r) => (
              <Table.Tr key={`${r.factor}|${r.action}`}>
                <Table.Td>{r.factor}</Table.Td>
                <Table.Td>{r.action}</Table.Td>
                <Table.Td ta="right">{fmtInt(r.ok)}</Table.Td>
                <Table.Td ta="right" c={r.fail > 0 ? 'orange' : undefined}>
                  {fmtInt(r.fail)}
                </Table.Td>
                <Table.Td ta="right">{pct(r.failPct)}</Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      )}
    </Card>
  )
}

// ── All-families view (power user, collapsed by default) ────────────────────

// Counter/gauge series as a table: one row per label combination, sorted by
// value, collapsed to the top rows when a metric has many. Zero-value series
// are hidden unless the operator asks for them.
function SeriesTable({ family, showZeros }: { family: MetricFamily; showZeros: boolean }) {
  const [expanded, setExpanded] = useState(false)
  const rows = useMemo(
    () =>
      family.samples
        .filter((s) => showZeros || s.value !== 0)
        .sort((a, b) => b.value - a.value),
    [family, showZeros],
  )
  if (rows.length === 0) {
    return (
      <Text size="sm" c="dimmed">
        No series recorded yet.
      </Text>
    )
  }
  const visible = expanded ? rows : rows.slice(0, VISIBLE_ROWS)
  return (
    <Stack gap="xs">
      <Table striped>
        <Table.Thead>
          <Table.Tr>
            {family.labelKeys.map((k) => (
              <Table.Th key={k}>{k}</Table.Th>
            ))}
            <Table.Th ta="right">Value</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {visible.map((s, i) => (
            <Table.Tr key={i}>
              {family.labelKeys.map((k) => (
                <Table.Td key={k}>{s.labels[k] ?? '–'}</Table.Td>
              ))}
              <Table.Td ta="right" fw={600}>
                {fmtInt(s.value)}
              </Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
      {rows.length > VISIBLE_ROWS && (
        <Button size="xs" variant="subtle" onClick={() => setExpanded((e) => !e)}>
          {expanded ? `Show top ${VISIBLE_ROWS}` : `Show all ${rows.length} series`}
        </Button>
      )}
    </Stack>
  )
}

// One series' bucket ladder: per-bucket increment (cumulative difference)
// with a share bar. Opt-in per series — the ladder is a distribution tool,
// not something an operator scans by default.
function BucketLadder({ buckets, total }: { buckets: HistogramBucket[]; total: number }) {
  const rows = buckets.map((b, i) => {
    const prevCum = i > 0 ? buckets[i - 1].cumulative : 0
    const increment = Math.max(0, b.cumulative - prevCum)
    return { le: b.le, increment, pct: total > 0 ? (increment / total) * 100 : 0 }
  })
  return (
    <Table striped>
      <Table.Thead>
        <Table.Tr>
          <Table.Th>Bucket</Table.Th>
          <Table.Th ta="right">Requests</Table.Th>
          <Table.Th>Share</Table.Th>
        </Table.Tr>
      </Table.Thead>
      <Table.Tbody>
        {rows.map((r) => (
          <Table.Tr key={r.le}>
            <Table.Td ff="monospace">
              {Number.isFinite(r.le) ? `≤ ${r.le}s` : '+Inf'}
            </Table.Td>
            <Table.Td ta="right">{fmtInt(r.increment)}</Table.Td>
            <Table.Td className="metric-bar">
              <Progress value={Math.min(100, r.pct)} size="sm" />
            </Table.Td>
          </Table.Tr>
        ))}
      </Table.Tbody>
    </Table>
  )
}

// Histogram: aggregate stats, then one row per labeled series (route×method)
// with percentiles — the actionable view — and the bucket ladder behind a
// per-series toggle. A labeled HistogramVec used to merge every series'
// buckets into one ladder (duplicate rows, first series' sum/count), which
// is why the per-series split lives in the parser now.
function HistogramView({ family, showZeros }: { family: MetricFamily; showZeros: boolean }) {
  const stats = histogramStats(family)
  const [openBuckets, setOpenBuckets] = useState<Record<number, boolean>>({})
  const series = family.series.filter((s) => {
    if (showZeros) return true
    const count =
      s.count ?? (s.buckets.length > 0 ? s.buckets[s.buckets.length - 1].cumulative : 0)
    return count > 0
  })
  return (
    <Stack gap="sm">
      <Group gap="sm" wrap="wrap">
        <Stat label="Count" value={fmtInt(stats.count)} />
        <Stat label="Avg" value={fmtDuration(stats.avg)} />
        <Stat label="p50" value={fmtDuration(stats.p50)} />
        <Stat label="p95" value={fmtDuration(stats.p95)} />
        <Stat label="p99" value={fmtDuration(stats.p99)} />
      </Group>
      {series.length === 0 ? (
        <Text size="sm" c="dimmed">
          No series recorded yet.
        </Text>
      ) : (
        <Table striped>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>Series</Table.Th>
              <Table.Th ta="right">Count</Table.Th>
              <Table.Th ta="right">Avg</Table.Th>
              <Table.Th ta="right">p50</Table.Th>
              <Table.Th ta="right">p95</Table.Th>
              <Table.Th ta="right">p99</Table.Th>
              <Table.Th />
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {series.map((s, i) => {
              const count =
                s.count ??
                (s.buckets.length > 0 ? s.buckets[s.buckets.length - 1].cumulative : 0)
              const label =
                Object.entries(s.labels).length > 0
                  ? Object.entries(s.labels)
                      .map(([k, v]) => `${k}=${v}`)
                      .join(' ')
                  : '(aggregate)'
              // Percentiles over THIS series' ladder; the stub keeps the
              // family shape `percentile` reads (buckets + count).
              const stub = { ...family, buckets: s.buckets, count }
              return (
                <Fragment key={i}>
                  <Table.Tr>
                    <Table.Td>
                      <Text size="xs" ff="monospace">
                        {label}
                      </Text>
                    </Table.Td>
                    <Table.Td ta="right">{fmtInt(count)}</Table.Td>
                    <Table.Td ta="right">
                      {fmtDuration(s.sum !== null && count > 0 ? s.sum / count : null)}
                    </Table.Td>
                    <Table.Td ta="right">{fmtDuration(percentile(stub, 0.5))}</Table.Td>
                    <Table.Td ta="right">{fmtDuration(percentile(stub, 0.95))}</Table.Td>
                    <Table.Td ta="right">{fmtDuration(percentile(stub, 0.99))}</Table.Td>
                    <Table.Td>
                      <Button
                        size="xs"
                        variant="subtle"
                        onClick={() => setOpenBuckets((o) => ({ ...o, [i]: !o[i] }))}
                      >
                        {openBuckets[i] ? 'Hide buckets' : 'Buckets'}
                      </Button>
                    </Table.Td>
                  </Table.Tr>
                  {openBuckets[i] && (
                    <Table.Tr>
                      <Table.Td colSpan={7}>
                        <BucketLadder buckets={s.buckets} total={count} />
                      </Table.Td>
                    </Table.Tr>
                  )}
                </Fragment>
              )
            })}
          </Table.Tbody>
        </Table>
      )}
    </Stack>
  )
}

function FamilyCard({ family, showZeros }: { family: MetricFamily; showZeros: boolean }) {
  const isCounter = family.type === 'counter' || family.name.endsWith('_total')
  const total = isCounter ? family.samples.reduce((a, s) => a + s.value, 0) : null
  return (
    <Paper withBorder radius="sm" p="md">
      <Stack gap="sm">
        <Group gap="sm" wrap="wrap">
          <Text ff="monospace" fw={600} size="sm">
            {family.name}
          </Text>
          {total !== null && (
            <Text size="sm">
              total <b>{fmtInt(total)}</b>
            </Text>
          )}
        </Group>
        {family.help && (
          <Text size="xs" c="dimmed">
            {family.help}
          </Text>
        )}
        {family.type === 'histogram' ? (
          <HistogramView family={family} showZeros={showZeros} />
        ) : (
          <SeriesTable family={family} showZeros={showZeros} />
        )}
      </Stack>
    </Paper>
  )
}

// ── The tab ─────────────────────────────────────────────────────────────────

function MetricsTab() {
  const { busy, error, run } = useApi()
  const [text, setText] = useState<string | null>(null)
  // The scrape BEFORE the latest one: the baseline for the delta basis. Kept
  // in a ref as well so `load` never reads a stale closure value.
  const [prevText, setPrevText] = useState<string | null>(null)
  const textRef = useRef<string | null>(null)
  const [basis, setBasis] = useState<'boot' | 'delta'>('boot')
  const [showRaw, setShowRaw] = useState(false)
  const [showZeros, setShowZeros] = useState(false)
  const [routeFilter, setRouteFilter] = useState('')

  const load = useCallback(async () => {
    const { ok, data } = await run(() => openapiOpsMetrics())
    if (!ok) return
    const next = typeof data === 'string' ? data : ''
    setPrevText(textRef.current)
    textRef.current = next
    setText(next)
  }, [run])

  useMount(load)

  const bootFamilies = useMemo(() => (text === null ? [] : parsePrometheus(text)), [text])
  const deltaFamilies = useMemo(
    () =>
      prevText === null || text === null
        ? []
        : diffMetrics(parsePrometheus(prevText), bootFamilies),
    [prevText, text, bootFamilies],
  )
  const families = basis === 'delta' ? deltaFamilies : bootFamilies

  const grouped = new Set<string>()
  for (const g of GROUPS) for (const f of families) if (g.match(f.name)) grouped.add(f.name)
  const others = families.filter((f) => !grouped.has(f.name))

  const renderGroup = (title: string, members: MetricFamily[]) =>
    members.length === 0 ? null : (
      <Stack key={title} gap="sm">
        <Text size="xs" fw={700} c="dimmed" tt="uppercase">
          {title}
        </Text>
        {members.map((f) => (
          <FamilyCard key={f.name} family={f} showZeros={showZeros} />
        ))}
      </Stack>
    )

  return (
    <Stack gap="md">
      <ErrorAlert error={error} />
      <Group gap="sm" wrap="wrap">
        <Button size="xs" onClick={load} loading={busy}>
          Reload
        </Button>
        <SegmentedControl
          size="xs"
          data={[
            { value: 'boot', label: 'Since boot' },
            { value: 'delta', label: 'Since last reload' },
          ]}
          value={basis}
          onChange={(v) => setBasis(v as 'boot' | 'delta')}
          disabled={prevText === null}
        />
        {prevText === null && (
          <Text size="xs" c="dimmed">
            Reload once to enable the delta basis.
          </Text>
        )}
        <TextInput
          size="xs"
          placeholder="Filter routes…"
          aria-label="Filter routes"
          value={routeFilter}
          onChange={(e) => setRouteFilter(e.currentTarget.value)}
          className="field-min-140"
        />
        <Switch
          size="xs"
          label="Show zero-value series"
          checked={showZeros}
          onChange={(e) => setShowZeros(e.currentTarget.checked)}
        />
        <Button size="xs" variant="subtle" onClick={() => setShowRaw((r) => !r)}>
          {showRaw ? 'Hide raw exposition' : 'Show raw exposition'}
        </Button>
        <Text size="xs" c="dimmed">
          Prometheus scrape of this process (all tenants); counters are cumulative.
        </Text>
      </Group>
      {showRaw && <pre className="metrics">{text ?? 'Loading…'}</pre>}
      {text === null ? (
        <Text size="sm" c="dimmed">
          Loading…
        </Text>
      ) : families.length === 0 && basis === 'boot' ? (
        <Text size="sm" c="dimmed">
          No metrics recorded yet — nothing has been served since boot.
        </Text>
      ) : (
        <>
          <HeadlineStrip families={families} />
          <FailedApisCard families={families} routeFilter={routeFilter} showZeros={showZeros} />
          <SlowApisCard families={families} routeFilter={routeFilter} showZeros={showZeros} />
          <ViolationsCard families={families} routeFilter={routeFilter} />
          <AttemptsCard families={families} />
          <Accordion variant="contained" chevronPosition="left">
            <Accordion.Item value="all">
              <Accordion.Control>
                <Text fw={600}>All metric families</Text>
              </Accordion.Control>
              <Accordion.Panel>
                <Stack gap="sm">
                  {GROUPS.map((g) =>
                    renderGroup(g.title, families.filter((f) => g.match(f.name))),
                  )}
                  {renderGroup('Other', others)}
                </Stack>
              </Accordion.Panel>
            </Accordion.Item>
          </Accordion>
        </>
      )}
    </Stack>
  )
}

export default MetricsTab