import { useCallback, useEffect, useRef, useState } from 'react'
import { Network, Globe } from 'lucide-react'
import { procnetApi, type AsnRow, type PeerRow } from '@/lib/procnet-api'
import { Badge } from '@/components/ui/badge'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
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

const peerColumns = [
  { key: 'pid', label: 'PID', numeric: true },
  { key: 'comm', label: '进程' },
  { key: 'peer', label: 'Socket 对端' },
  { key: 'protocol', label: '协议' },
  { key: 'domain', label: '访问域名' },
  {
    key: 'target_ip',
    label: '请求目标 IP',
    title:
      '请求中显式指定的目标 IP（如 HTTP CONNECT 直填 IP）；未观测到访问目标时为 socket 对端 IP',
  },
  {
    key: 'asn',
    label: '对端 ASN',
    title: 'Socket 对端的 ASN，公网地址自动查询',
  },
  { key: 'tx_bytes', label: '发送', numeric: true },
  { key: 'rx_bytes', label: '接收', numeric: true },
] as const

const destinationSources: Record<string, string> = {
  tls_sni: 'TLS SNI',
  http_connect: 'HTTP CONNECT',
  http_host: 'HTTP Host',
}

export function PeersView({ initialPid }: { initialPid?: number }) {
  const [since, setSince] = useState('3600')
  const [top, setTop] = useState('20')
  const [processFilter, setProcessFilter] = useState(String(initialPid ?? ''))
  const latestRequest = useRef(0)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<unknown>(null)
  const [rows, setRows] = useState<PeerRow[]>([])
  const [sort, setSort] = useState<
    TableSort<(typeof peerColumns)[number]['key'] | 'total_bytes'>
  >({
    key: 'total_bytes',
    direction: 'descending',
  })

  const load = useCallback(() => {
    const request = ++latestRequest.current
    const filter = processFilter.trim()
    const isPid = /^\d+$/.test(filter)
    const exactPid = filter === String(initialPid) ? initialPid : undefined
    setError(null)
    procnetApi
      .peers({
        since: Number(since),
        top: Number(top),
        pid: exactPid,
        pidPrefix: isPid && exactPid === undefined ? filter : undefined,
        name: isPid ? undefined : filter,
      })
      .then((r) => {
        if (request !== latestRequest.current) return
        setRows(r.rows)
        setLoading(false)
      })
      .catch((e) => {
        if (request !== latestRequest.current) return
        setError(e)
        setLoading(false)
      })
  }, [since, top, processFilter, initialPid])

  usePolling(load, 10_000, true)

  const [lookups, setLookups] = useState(new Map<string, AsnRow>())
  const lookupInProgress = useRef(false)
  const retryAfter = useRef(new Map<string, number>())

  useEffect(() => {
    if (lookupInProgress.current) return
    const now = Date.now()
    for (const [ip, deadline] of retryAfter.current) {
      if (deadline <= now) retryAfter.current.delete(ip)
    }
    const ips = [
      ...new Set(
        rows.flatMap(({ ip, asn }) =>
          ip &&
          !asn &&
          !lookups.has(ip.toLowerCase()) &&
          !retryAfter.current.has(ip.toLowerCase())
            ? [ip.toLowerCase()]
            : []
        )
      ),
    ].slice(0, 50)
    if (!ips.length) return

    lookupInProgress.current = true
    for (const ip of ips) retryAfter.current.set(ip, now + 60_000)
    void procnetApi
      .asn(ips.join(','))
      .then(({ rows: results }) => {
        setLookups((previous) => {
          const next = new Map(previous)
          for (const result of results) {
            if (result.asn || result.private) next.set(result.ip, result)
          }
          return new Map([...next].slice(-500))
        })
      })
      .catch(() => {
        // Keep traffic visible and back off before retrying the lookup.
      })
      .finally(() => {
        lookupInProgress.current = false
      })
  }, [rows, lookups])

  const sortedRows =
    sort.key === 'total_bytes'
      ? rows
      : sortRows(
          rows,
          (row) => {
            if (sort.key === 'asn')
              return (row.asn ?? lookups.get(row.ip?.toLowerCase())?.asn)?.asn
            return row[sort.key]
          },
          sort.direction
        )

  return (
    <>
      <PageHeader
        title='进程 × 对端'
        desc='按进程、socket 对端和观测到的访问目标统计流量。通过代理时，socket 对端显示代理地址。'
        onRefresh={load}
        refreshing={loading}
      />
      <div className='mb-4 flex flex-wrap items-center gap-3'>
        <WindowSelect value={since} onChange={setSince} />
        <select
          className='h-9 w-24 rounded-md border border-input bg-transparent px-3 text-sm'
          value={top}
          onChange={(e) => setTop(e.target.value)}
        >
          <option value='10'>top 10</option>
          <option value='20'>top 20</option>
          <option value='50'>top 50</option>
          <option value='100'>top 100</option>
        </select>
        <Input
          className='w-40'
          aria-label='按 PID 或进程名筛选'
          placeholder='PID 或进程名'
          value={processFilter}
          onChange={(e) => setProcessFilter(e.target.value)}
        />
      </div>

      {error && <ApiErrorBanner error={error} retry={load} />}

      <Card>
        <CardHeader>
          <CardTitle>
            <span className='flex items-center gap-2'>
              <Network className='h-4 w-4 text-muted-foreground' /> 对端排行
            </span>
          </CardTitle>
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className='space-y-2'>
              <Skeleton className='h-8 w-full' />
              <Skeleton className='h-8 w-full' />
            </div>
          ) : rows.length === 0 ? (
            <p className='py-8 text-center text-sm text-muted-foreground'>
              {processFilter.trim()
                ? '没有匹配的对端数据。'
                : '该时间窗口内没有对端数据。'}
            </p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  {peerColumns.map((column) => (
                    <SortableHead
                      key={column.key}
                      column={column.key}
                      sort={sort}
                      onSort={setSort}
                      numeric={'numeric' in column && column.numeric}
                      title={'title' in column ? column.title : undefined}
                    >
                      {column.label}
                    </SortableHead>
                  ))}
                </TableRow>
              </TableHeader>
              <TableBody>
                {sortedRows.map((r) => {
                  const lookup = lookups.get(r.ip?.toLowerCase())
                  const asn = r.asn ?? lookup?.asn
                  return (
                    <TableRow
                      key={JSON.stringify([
                        r.pid,
                        r.comm,
                        r.peer,
                        r.protocol,
                        r.domain,
                        r.target_ip,
                        r.destination_source,
                      ])}
                    >
                      <TableCell className='font-mono text-xs text-muted-foreground'>
                        {r.pid}
                      </TableCell>
                      <TableCell className='font-medium'>{r.comm}</TableCell>
                      <TableCell>
                        <span className='font-mono text-xs'>{r.peer}</span>
                      </TableCell>
                      <TableCell className='font-mono text-xs'>
                        {r.protocol ?? '未知'}
                      </TableCell>
                      <TableCell
                        title={
                          r.domain
                            ? destinationSources[r.destination_source ?? '']
                            : undefined
                        }
                      >
                        {r.domain ? (
                          <span className='font-mono text-xs'>{r.domain}</span>
                        ) : (
                          <span className='text-xs text-muted-foreground'>
                            {r.target_ip ? '—' : '未知'}
                          </span>
                        )}
                      </TableCell>
                      <TableCell
                        className='font-mono text-xs'
                        title={
                          r.target_ip
                            ? destinationSources[r.destination_source ?? '']
                            : undefined
                        }
                      >
                        {r.target_ip ?? '—'}
                      </TableCell>
                      <TableCell>
                        {asn ? (
                          <Badge
                            variant='secondary'
                            className='gap-1 font-mono text-xs'
                          >
                            <Globe className='h-3 w-3' />
                            {asn.asn} {asn.cc}
                          </Badge>
                        ) : (
                          <span className='text-xs text-muted-foreground'>
                            {r.ip && !lookup?.private ? '暂无 ASN' : '—'}
                          </span>
                        )}
                      </TableCell>
                      <TableCell className='text-right font-mono'>
                        {r.tx_human}
                      </TableCell>
                      <TableCell className='text-right font-mono'>
                        {r.rx_human}
                      </TableCell>
                    </TableRow>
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
