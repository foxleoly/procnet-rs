import { Fragment, useCallback, useMemo, useRef, useState } from 'react'
import { Link } from '@tanstack/react-router'
import {
  Activity,
  ArrowDownToLine,
  ArrowUpFromLine,
  ChevronRight,
  Cpu,
  Network,
  type LucideIcon,
} from 'lucide-react'
import { Pie, PieChart, ResponsiveContainer, Tooltip } from 'recharts'
import {
  procnetApi,
  type Health,
  type PeerIpTraffic,
  type TrafficRow,
} from '@/lib/procnet-api'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import {
  Table,
  TableBody,
  TableCell,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { ApiErrorBanner, PageHeader, usePolling, WindowSelect } from './common'
import { sortRows, type TableSort } from './sort-rows'
import { SortableHead } from './sortable-head'

const processColumns = [
  { key: 'name', label: '进程名', numeric: false },
  { key: 'count', label: 'PID 数', numeric: true },
  { key: 'tx', label: '发送', numeric: true },
  { key: 'rx', label: '接收', numeric: true },
  { key: 'total', label: '合计', numeric: true },
] as const

const REFRESH_MODE_KEY = 'procnet.dashboardRefreshMode'
const refreshModes = [
  { value: 'auto', label: '自动' },
  { value: '5', label: '5 秒' },
  { value: '10', label: '10 秒' },
  { value: '30', label: '30 秒' },
  { value: 'off', label: '关闭' },
]

const dimensions = [
  { key: 'total', title: '总流量', icon: Activity },
  { key: 'tx', title: '发送流量', icon: ArrowUpFromLine },
  { key: 'rx', title: '接收流量', icon: ArrowDownToLine },
] as const

type Dimension = (typeof dimensions)[number]['key']
type ProcessGroup = Record<Dimension, number> & {
  name: string
  processes: TrafficRow[]
}

type Distribution = {
  title: string
  icon: LucideIcon
  slices: { id: string; name: string; bytes: number; fill: string }[]
  total: number
}

const sliceColors = [
  'var(--chart-1)',
  'var(--chart-2)',
  'var(--chart-3)',
  'var(--chart-4)',
  'var(--chart-5)',
  '#60a5fa',
  '#c084fc',
  '#f472b6',
  '#4ade80',
  '#f87171',
  '#818cf8',
  '#2dd4bf',
  '#a3e635',
  '#e879f9',
  '#fb923c',
]
const percent = new Intl.NumberFormat('zh-CN', {
  style: 'percent',
  maximumFractionDigits: 1,
})

function summarize(rows: TrafficRow[]) {
  const byName = new Map<string, ProcessGroup>()
  const totals = { tx: 0, rx: 0, total: 0 }
  for (const row of rows) {
    const bytes = row.tx_bytes + row.rx_bytes
    if (bytes === 0) continue
    let group = byName.get(row.comm)
    if (!group) {
      group = { name: row.comm, processes: [], tx: 0, rx: 0, total: 0 }
      byName.set(row.comm, group)
    }
    group.tx += row.tx_bytes
    group.rx += row.rx_bytes
    group.total += bytes
    group.processes.push(row)
    totals.tx += row.tx_bytes
    totals.rx += row.rx_bytes
    totals.total += bytes
  }

  const groups = [...byName.values()].sort((a, b) => b.total - a.total)
  const colors = new Map<string, string>()
  const charts = dimensions.map((dimension) => {
    const { key } = dimension
    const leaders = (
      key === 'total' ? groups : [...groups].sort((a, b) => b[key] - a[key])
    )
      .slice(0, 5)
      .filter((group) => group[key] > 0)
    let remaining = totals[key]
    const slices = leaders.map((group) => {
      let fill = colors.get(group.name)
      if (!fill) {
        fill = sliceColors[colors.size]
        colors.set(group.name, fill)
      }
      remaining -= group[key]
      return {
        id: `process:${group.name}`,
        name: group.name || '未命名进程',
        bytes: group[key],
        fill,
      }
    })
    if (remaining > 0) {
      slices.push({
        id: 'other',
        name: '其他进程',
        bytes: remaining,
        fill: 'var(--muted-foreground)',
      })
    }
    return { ...dimension, slices, total: totals[key] }
  })
  return { groups, totals, charts }
}

function peerIpDistribution(data: PeerIpTraffic | null): Distribution {
  const total = data?.total_bytes ?? 0
  let remaining = total
  const slices = (data?.rows ?? []).map(({ ip, total_bytes }, index) => {
    remaining -= total_bytes
    return { id: ip, name: ip, bytes: total_bytes, fill: sliceColors[index] }
  })
  if (remaining > 0) {
    slices.push({
      id: 'other',
      name: '其他 IP',
      bytes: remaining,
      fill: 'var(--muted-foreground)',
    })
  }
  return { title: '对端 IP 流量', icon: Network, slices, total }
}

function DistributionCard({
  chart,
  loading,
  error,
}: {
  chart: Distribution
  loading: boolean
  error?: string | null
}) {
  const { title, icon: Icon, slices, total } = chart
  return (
    <Card className='min-w-0 gap-4' role='group' aria-label={`${title}分布`}>
      <CardHeader className='px-5'>
        <CardTitle className='flex items-center gap-2'>
          <Icon className='size-4 text-muted-foreground' />
          {title}分布
        </CardTitle>
      </CardHeader>
      <CardContent className='px-5'>
        {loading ? (
          <Skeleton className='mx-auto size-44 rounded-full' />
        ) : error ? (
          <p
            role='status'
            className='grid h-48 place-items-center text-center text-sm text-muted-foreground'
          >
            {error}
          </p>
        ) : total > 0 ? (
          <>
            <div className='relative h-48 min-w-0'>
              <ResponsiveContainer
                width='100%'
                height='100%'
                initialDimension={{ width: 288, height: 192 }}
              >
                <PieChart>
                  <Pie
                    data={slices}
                    dataKey='bytes'
                    nameKey='name'
                    innerRadius='65%'
                    outerRadius='92%'
                    stroke='var(--card)'
                    strokeWidth={2}
                    startAngle={90}
                    endAngle={-270}
                    isAnimationActive={false}
                  />
                  <Tooltip
                    formatter={(value) => formatBytes(Number(value ?? 0))}
                    contentStyle={{
                      background: 'var(--popover)',
                      borderColor: 'var(--border)',
                      borderRadius: 8,
                    }}
                    itemStyle={{ color: 'var(--popover-foreground)' }}
                  />
                </PieChart>
              </ResponsiveContainer>
              <div className='pointer-events-none absolute inset-0 grid place-items-center'>
                <span className='text-xl font-semibold tracking-tight tabular-nums'>
                  {formatBytes(total)}
                </span>
              </div>
            </div>
            <ul className='mt-3 space-y-1.5 text-xs'>
              {slices.map((slice) => (
                <li
                  key={slice.id}
                  className='grid grid-cols-[minmax(0,1fr)_auto_3.5rem] items-center gap-2'
                >
                  <span className='flex min-w-0 items-center gap-2'>
                    <span
                      aria-hidden
                      className='size-2.5 shrink-0 rounded-full'
                      style={{ backgroundColor: slice.fill }}
                    />
                    <span className='truncate' title={slice.name}>
                      {slice.name}
                    </span>
                  </span>
                  <span className='text-right tabular-nums'>
                    {formatBytes(slice.bytes)}
                  </span>
                  <span className='text-right text-muted-foreground tabular-nums'>
                    {percent.format(slice.bytes / total)}
                  </span>
                </li>
              ))}
            </ul>
          </>
        ) : (
          <p className='grid h-48 place-items-center text-sm text-muted-foreground'>
            该时段无{title}
          </p>
        )}
      </CardContent>
    </Card>
  )
}

function ageText(sec: number | null): string {
  if (sec === null) return '暂无采集'
  if (sec < 5) return '刚刚采集'
  if (sec < 60) return `${sec} 秒前采集`
  if (sec < 3600) return `${Math.floor(sec / 60)} 分钟前采集`
  if (sec < 86400) return `${Math.floor(sec / 3600)} 小时前采集`
  return `${Math.floor(sec / 86400)} 天前采集`
}

export function TrafficView() {
  const [since, setSince] = useState('3600')
  const [refreshMode, setRefreshMode] = useState(() => {
    const saved = localStorage.getItem(REFRESH_MODE_KEY)
    return refreshModes.find(({ value }) => value === saved)?.value ?? '10'
  })
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<unknown>(null)
  const [health, setHealth] = useState<Pick<Health, 'latest_age_sec'> | null>(null)
  const [rows, setRows] = useState<TrafficRow[]>([])
  const [peerIps, setPeerIps] = useState<PeerIpTraffic | null>(null)
  const [peerIpsLoading, setPeerIpsLoading] = useState(true)
  const [peerIpsError, setPeerIpsError] = useState<string | null>(null)
  const [expanded, setExpanded] = useState<string | null>(null)
  const [sort, setSort] = useState<
    TableSort<(typeof processColumns)[number]['key']>
  >({
    key: 'total',
    direction: 'descending',
  })
  const latestRequest = useRef(0)

  const load = useCallback(() => {
    const request = ++latestRequest.current
    setError(null)
    procnetApi
      .traffic({ since: Number(since) })
      .then(({ rows }) => {
        if (request === latestRequest.current) setRows(rows)
      })
      .catch((cause) => {
        if (request === latestRequest.current) setError(cause)
      })
      .finally(() => {
        if (request === latestRequest.current) setLoading(false)
      })
    procnetApi
      .peerIps(Number(since))
      .then((result) => {
        if (request !== latestRequest.current) return
        setPeerIps(result)
        setPeerIpsError(null)
      })
      .catch(() => {
        if (request === latestRequest.current)
          setPeerIpsError('无法加载对端 IP 流量')
      })
      .finally(() => {
        if (request === latestRequest.current) setPeerIpsLoading(false)
      })
    procnetApi
      .freshness()
      .then((result) => {
        if (request === latestRequest.current) setHealth(result)
      })
      .catch(() => {})
  }, [since])

  const windowSeconds = Number(since)
  const autoInterval =
    windowSeconds <= 3600 ? 10 : windowSeconds <= 21600 ? 30 : 60
  const refreshSeconds =
    refreshMode === 'auto'
      ? autoInterval
      : Number(refreshMode === 'off' ? 0 : refreshMode)
  usePolling(load, refreshSeconds * 1000, refreshSeconds > 0)
  const { groups, totals, charts } = useMemo(() => summarize(rows), [rows])
  const sortedGroups =
    sort.key === 'total' && sort.direction === 'descending'
      ? groups
      : sortRows(
          groups,
          (group) =>
            sort.key === 'count' ? group.processes.length : group[sort.key],
          sort.direction
        )
  const metrics = [
    ...dimensions.map(({ key, title, icon }) => ({
      title,
      icon,
      value: formatBytes(totals[key]),
    })),
    {
      title: '活跃进程名',
      icon: Cpu,
      value: groups.length.toLocaleString('zh-CN'),
    },
  ]

  return (
    <>
      <PageHeader
        title='流量概览'
        onRefresh={load}
        refreshing={loading}
        refreshOptions={
          <Select
            value={refreshMode}
            onValueChange={(value) => {
              localStorage.setItem(REFRESH_MODE_KEY, value)
              setRefreshMode(value)
            }}
          >
            <SelectTrigger size='sm' aria-label='自动刷新'>
              <SelectValue>
                {refreshMode === 'off'
                  ? '自动刷新关闭'
                  : `${refreshMode === 'auto' ? '自动' : '每'} ${refreshSeconds} 秒`}
              </SelectValue>
            </SelectTrigger>
            <SelectContent>
              {refreshModes.map(({ value, label }) => (
                <SelectItem key={value} value={value}>
                  {label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        }
      />
      <div className='mb-4 flex flex-wrap items-center gap-3'>
        <WindowSelect
          value={since}
          onChange={(value) => {
            setLoading(true)
            setPeerIpsLoading(true)
            setSince(value)
          }}
        />
        {health && (
          <span className='inline-flex items-center gap-2 text-xs text-muted-foreground'>
            <span
              aria-hidden
              className={`size-2 rounded-full ${health.latest_age_sec !== null && health.latest_age_sec < 15 ? 'bg-emerald-500' : 'bg-muted-foreground'}`}
            />
            {ageText(health.latest_age_sec)}
          </span>
        )}
      </div>
      {error && <ApiErrorBanner error={error} retry={load} />}

      <div className='grid grid-cols-2 gap-3 lg:grid-cols-4'>
        {metrics.map(({ title, icon: Icon, value }) => (
          <Card key={title} className='min-w-0 gap-2 py-4'>
            <CardHeader className='px-4 sm:px-5'>
              <CardTitle className='flex items-center justify-between gap-2 text-sm font-medium text-muted-foreground'>
                {title}
                <Icon className='size-4 shrink-0' />
              </CardTitle>
            </CardHeader>
            <CardContent className='px-4 text-xl font-semibold tracking-tight tabular-nums sm:px-5 sm:text-2xl'>
              {loading ? <Skeleton className='h-7 w-20' /> : value}
            </CardContent>
          </Card>
        ))}
      </div>

      <div className='mt-4 grid gap-3 md:grid-cols-2 2xl:grid-cols-4'>
        {charts.map((chart) => (
          <DistributionCard key={chart.key} chart={chart} loading={loading} />
        ))}
        <DistributionCard
          chart={peerIpDistribution(peerIps)}
          loading={peerIpsLoading}
          error={peerIpsError}
        />
      </div>

      <Card className='mt-4 gap-4'>
        <CardHeader>
          <CardTitle>进程流量排行</CardTitle>
        </CardHeader>
        <CardContent>
          {loading ? (
            <Skeleton className='h-16 w-full' />
          ) : groups.length === 0 ? (
            <p className='py-4 text-center text-sm text-muted-foreground'>
              该时段没有进程流量。
            </p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  {processColumns.map(({ key, label, numeric }) => (
                    <SortableHead
                      key={key}
                      column={key}
                      sort={sort}
                      onSort={setSort}
                      numeric={numeric}
                    >
                      {label}
                    </SortableHead>
                  ))}
                </TableRow>
              </TableHeader>
              <TableBody>
                {sortedGroups.map((group) => {
                  const open = expanded === group.name
                  return (
                    <Fragment key={group.name}>
                      <TableRow>
                        <TableCell className='font-medium'>
                          <Button
                            variant='ghost'
                            size='sm'
                            className='-ms-2 px-2'
                            aria-expanded={open}
                            onClick={() =>
                              setExpanded(open ? null : group.name)
                            }
                          >
                            <ChevronRight
                              className={open ? 'rotate-90' : undefined}
                            />
                            {group.name || '未命名进程'}
                          </Button>
                        </TableCell>
                        <TableCell className='text-right tabular-nums'>
                          {group.processes.length}
                        </TableCell>
                        <TableCell className='text-right tabular-nums'>
                          {formatBytes(group.tx)}
                        </TableCell>
                        <TableCell className='text-right tabular-nums'>
                          {formatBytes(group.rx)}
                        </TableCell>
                        <TableCell className='text-right font-semibold tabular-nums'>
                          {formatBytes(group.total)}
                        </TableCell>
                      </TableRow>
                      {open &&
                        group.processes.map((row) => (
                          <TableRow
                            key={row.pid}
                            className='bg-muted/50 text-muted-foreground'
                          >
                            <TableCell className='ps-8 font-mono text-xs'>
                              <Link
                                to='/peers'
                                search={{ pid: row.pid }}
                                className='text-primary underline underline-offset-2'
                              >
                                PID {row.pid}
                              </Link>
                            </TableCell>
                            <TableCell />
                            <TableCell className='text-right tabular-nums'>
                              {formatBytes(row.tx_bytes)}
                            </TableCell>
                            <TableCell className='text-right tabular-nums'>
                              {formatBytes(row.rx_bytes)}
                            </TableCell>
                            <TableCell className='text-right tabular-nums'>
                              {formatBytes(row.tx_bytes + row.rx_bytes)}
                            </TableCell>
                          </TableRow>
                        ))}
                    </Fragment>
                  )
                })}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </>
  )
}

function formatBytes(bytes: number): string {
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB']
  let unit = 0
  while (bytes >= 1000 && unit < units.length - 1) {
    bytes /= 1000
    unit++
  }
  return `${unit === 0 ? bytes : bytes.toFixed(1)} ${units[unit]}`
}
