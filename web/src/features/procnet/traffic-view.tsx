// 每进程流量（/api/traffic）+ 服务健康（/api/health）
import { useState } from 'react'
import {
  Card,
  CardContent,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { Skeleton } from '@/components/ui/skeleton'
import {
  Activity,
  ArrowDownToLine,
  ArrowUpFromLine,
  Cpu,
  Database,
} from 'lucide-react'
import { procnetApi, Health, TrafficRow } from '@/lib/procnet-api'
import {
  ApiErrorBanner,
  PageHeader,
  usePolling,
  WindowSelect,
} from './common'

function ageText(sec: number | null): string {
  if (sec === null) return '无数据（先在本机跑 procnet log 采集）'
  if (sec < 5) return '刚刚'
  if (sec < 60) return `${sec}s 前`
  if (sec < 3600) return `${Math.floor(sec / 60)} 分钟前`
  if (sec < 86400) return `${Math.floor(sec / 3600)} 小时前`
  return `${Math.floor(sec / 86400)} 天前`
}

export function TrafficView() {
  const [since, setSince] = useState('3600')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<unknown>(null)
  const [health, setHealth] = useState<Health | null>(null)
  const [rows, setRows] = useState<TrafficRow[]>([])

  const load = () => {
    setError(null)
    procnetApi
      .traffic({ since: Number(since) })
      .then((r) => {
        setRows(r.rows)
        setLoading(false)
      })
      .catch((e) => {
        setError(e)
        setLoading(false)
      })
    procnetApi.health().then(setHealth).catch(() => {})
  }

  usePolling(load, 10_000, true, [since])

  const totalTx = rows.reduce((a, r) => a + r.tx_bytes, 0)
  const totalRx = rows.reduce((a, r) => a + r.rx_bytes, 0)

  return (
    <>
      <PageHeader
        title='流量概览'
        desc={`近 ${Number(since) / 3600 >= 1 ? `${(Number(since) / 3600).toFixed(1)} 小时` : `${Math.round(Number(since) / 60)} 分钟`} 每进程累计（数据源: SQLite，由 procnet log 采集）`}
        onRefresh={load}
        refreshing={loading}
      />
      <div className='mb-4 flex items-center gap-3'>
        <WindowSelect value={since} onChange={setSince} />
        {health && (
          <span className='text-xs text-muted-foreground'>
            {health.auth === 'token-required' ? '鉴权: token' : '鉴权: 开放(本机)'} ·
            最新采集 {ageText(health.latest_age_sec)} · {health.traffic_rows} 行
          </span>
        )}
      </div>

      {error && <ApiErrorBanner error={error} retry={load} />}

      <div className='grid gap-4 sm:grid-cols-3'>
        <Card>
          <CardHeader className='flex flex-row items-center justify-between space-y-0 pb-2'>
            <CardTitle className='text-sm font-medium'>
              <span className='flex items-center gap-2'>
                <ArrowUpFromLine className='h-4 w-4 text-muted-foreground' /> 总发送
              </span>
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className='text-2xl font-bold'>{fmt(totalTx)}</div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className='flex flex-row items-center justify-between space-y-0 pb-2'>
            <CardTitle className='text-sm font-medium'>
              <span className='flex items-center gap-2'>
                <ArrowDownToLine className='h-4 w-4 text-muted-foreground' /> 总接收
              </span>
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className='text-2xl font-bold'>{fmt(totalRx)}</div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className='flex flex-row items-center justify-between space-y-0 pb-2'>
            <CardTitle className='text-sm font-medium'>
              <span className='flex items-center gap-2'>
                <Cpu className='h-4 w-4 text-muted-foreground' /> 有流量进程
              </span>
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className='text-2xl font-bold'>{rows.length}</div>
          </CardContent>
        </Card>
      </div>

      <Card className='mt-4'>
        <CardHeader>
          <CardTitle>
            <span className='flex items-center gap-2'>
              <Activity className='h-4 w-4 text-muted-foreground' /> 每进程流量（按总流量降序）
            </span>
          </CardTitle>
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className='space-y-2'>
              <Skeleton className='h-8 w-full' />
              <Skeleton className='h-8 w-full' />
              <Skeleton className='h-8 w-full' />
            </div>
          ) : rows.length === 0 ? (
            <p className='py-8 text-center text-sm text-muted-foreground'>
              该窗口无数据。本机先跑 <code>sudo procnet log</code> 采集。
              {health && (
                <>
                  {' '}
                  （库: <Database className='inline h-3 w-3' /> {health.db}）
                </>
              )}
            </p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>PID</TableHead>
                  <TableHead>进程</TableHead>
                  <TableHead className='text-right'>发送</TableHead>
                  <TableHead className='text-right'>接收</TableHead>
                  <TableHead className='text-right'>合计</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.map((r) => (
                  <TableRow key={`${r.pid}-${r.comm}`}>
                    <TableCell className='font-mono text-xs text-muted-foreground'>
                      {r.pid}
                    </TableCell>
                    <TableCell className='font-medium'>{r.comm}</TableCell>
                    <TableCell className='text-right font-mono'>{r.tx_human}</TableCell>
                    <TableCell className='text-right font-mono'>{r.rx_human}</TableCell>
                    <TableCell className='text-right font-mono font-semibold'>
                      {r.total_human}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </>
  )
}

function fmt(b: number): string {
  if (b < 1000) return `${b}B`
  const u = ['KB', 'MB', 'GB', 'TB', 'PB']
  let d = b / 1000
  let i = 0
  while (d >= 1000 && i < u.length - 1) {
    d /= 1000
    i++
  }
  return `${d.toFixed(1)}${u[i]}`
}
