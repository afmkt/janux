import { useCallback, useMemo, useState } from 'react'
import { Badge, Button, Group, Paper, Progress, Stack, Switch, Table, Text } from '@mantine/core'
import { openapiOpsMetrics } from '../../api'
import { ErrorAlert } from '../ErrorAlert'
import { useApi, useMount } from '../common'
import {
  fmtDuration,
  fmtInt,
  histogramStats,
  parsePrometheus,
  type MetricFamily,
} from '../metrics'

// G-163: the admin-gated Prometheus metrics endpoint had no view. The first
// view dumped the raw exposition text — one line per series and per histogram
// bucket, which for a live process is thousands of unreadable lines. This view
// parses the exposition (./metrics) into families and renders what an operator
// actually scans: an at-a-glance summary, grouped cards, sorted/capped series
// tables and bucket-distribution bars. The raw text stays one click away for
// anyone who needs the wire format itself.

// How many series a table shows before collapsing behind "Show all".
const VISIBLE_SERIES = 12

// Display grouping of the janux metric names (src/ops.rs). Unknown future
// metrics land in "Other" rather than disappearing.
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

// The at-a-glance strip: request volume, error share and latency quantiles,
// computed from the two HTTP families. Renders nothing when neither exists
// (e.g. a process that has served no requests yet).
function SummaryStrip({ families }: { families: MetricFamily[] }) {
  const req = families.find((f) => f.name === 'janux_http_requests_total')
  const dur = families.find((f) => f.name === 'janux_http_request_duration_seconds')
  if (!req && !dur) return null
  const total = req ? req.samples.reduce((a, s) => a + s.value, 0) : 0
  const errors = req
    ? req.samples.reduce(
        (a, s) => a + (s.labels.status?.startsWith('4') || s.labels.status?.startsWith('5') ? s.value : 0),
        0,
      )
    : 0
  const stats = dur ? histogramStats(dur) : null
  return (
    <Group gap="sm" wrap="wrap">
      {req && <Stat label="Requests" value={fmtInt(total)} />}
      {req && (
        <Stat
          label="Errors (4xx/5xx)"
          value={total > 0 ? `${fmtInt(errors)} (${((errors / total) * 100).toFixed(1)}%)` : '0'}
        />
      )}
      {stats && stats.count > 0 && <Stat label="Avg latency" value={fmtDuration(stats.avg)} />}
      {stats && <Stat label="p95 latency" value={fmtDuration(stats.p95)} />}
    </Group>
  )
}

// Counter/gauge series as a table: one row per label combination, sorted by
// value, collapsed to the top rows when a metric has many (requests_total
// carries one series per route × method × status). Zero-value series are
// hidden unless the operator asks for them.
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
  const visible = expanded ? rows : rows.slice(0, VISIBLE_SERIES)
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
      {rows.length > VISIBLE_SERIES && (
        <Button size="xs" variant="subtle" onClick={() => setExpanded((e) => !e)}>
          {expanded ? `Show top ${VISIBLE_SERIES}` : `Show all ${rows.length} series`}
        </Button>
      )}
    </Stack>
  )
}

// Histogram as stats + a bucket-distribution table: the per-bucket increment
// (cumulative difference) with a share bar, instead of one raw line per bucket.
function HistogramView({ family }: { family: MetricFamily }) {
  const stats = histogramStats(family)
  // Per-bucket increment = this bucket's cumulative minus the previous
  // bucket's (0 for the first); read positionally so nothing mutates.
  const rows = family.buckets.map((b, i) => {
    const prevCum = i > 0 ? family.buckets[i - 1].cumulative : 0
    const increment = Math.max(0, b.cumulative - prevCum)
    return { le: b.le, increment, pct: stats.count > 0 ? (increment / stats.count) * 100 : 0 }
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
              <Table.Td ff="monospace">{Number.isFinite(r.le) ? `≤ ${r.le}s` : '+Inf'}</Table.Td>
              <Table.Td ta="right">{fmtInt(r.increment)}</Table.Td>
              <Table.Td className="metric-bar">
                <Progress value={Math.min(100, r.pct)} size="sm" />
              </Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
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
          <Badge variant="light" size="sm">
            {family.type}
          </Badge>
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
          <HistogramView family={family} />
        ) : (
          <SeriesTable family={family} showZeros={showZeros} />
        )}
      </Stack>
    </Paper>
  )
}

function MetricsTab() {
  const { busy, error, run } = useApi()
  const [text, setText] = useState<string | null>(null)
  const [showRaw, setShowRaw] = useState(false)
  const [showZeros, setShowZeros] = useState(false)

  const load = useCallback(async () => {
    const { ok, data } = await run(() => openapiOpsMetrics())
    if (!ok) return
    setText(typeof data === 'string' ? data : '')
  }, [run])

  useMount(load)

  const families = useMemo(() => (text === null ? [] : parsePrometheus(text)), [text])
  // Families not claimed by a display group, rendered under "Other".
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
          Prometheus scrape of this process (all tenants).
        </Text>
      </Group>
      {showRaw && <pre className="metrics">{text ?? 'Loading…'}</pre>}
      {text === null ? (
        <Text size="sm" c="dimmed">
          Loading…
        </Text>
      ) : families.length === 0 ? (
        <Text size="sm" c="dimmed">
          No metrics recorded yet — nothing has been served since boot.
        </Text>
      ) : (
        <>
          <SummaryStrip families={families} />
          {GROUPS.map((g) =>
            renderGroup(g.title, families.filter((f) => g.match(f.name))),
          )}
          {renderGroup('Other', others)}
        </>
      )}
    </Stack>
  )
}

export default MetricsTab