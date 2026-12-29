// 进程 × 对端（/api/peers），附本地 ASN 缓存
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
import { Badge } from '@/components/ui/badge'
import { Skeleton } from '@/components/ui/skeleton'
import { Input } from '@/components/ui/input'
import { Network, Globe } from 'lucide-react'
import { procnetApi, PeerRow } from '@/lib/procnet-api'
import {
  ApiErrorBanner,
  PageHeader,
  usePolling,
  WindowSelect,
} from './common'

export function PeersView() {
  const [since, setSince] = useState('3600')
  const [top, setTop] = useState('20')
  const [pid, setPid] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<unknown>(null)
  const [rows, setRows] = useState<PeerRow[]>([])

  const load = () => {
    setError(null)
    procnetApi
      .peers({
        since: Number(since),
        top: Number(top),
        pid: pid ? Number(pid) : undefined,
      })
      .then((r) => {
        setRows(r.rows)
        setLoading(false)
      })
      .catch((e) => {
        setError(e)
        setLoading(false)
      })
  }

  usePolling(load, 10_000, true, [since, top, pid])

  return (
    <>
      <PageHeader
        title='进程 × 对端'
        desc='窗口内 进程×(目的IP:端口) top N，ASN 来自本地缓存（不外发）'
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
          placeholder='按 PID 过滤（可选）'
          value={pid}
          onChange={(e) => setPid(e.target.value.replace(/\D/g, ''))}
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
              该窗口无对端数据（peer_traffic 表为空——先跑 procnet log）。
            </p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>PID</TableHead>
                  <TableHead>进程</TableHead>
                  <TableHead>对端</TableHead>
                  <TableHead>ASN</TableHead>
                  <TableHead className='text-right'>发送</TableHead>
                  <TableHead className='text-right'>接收</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.map((r) => (
                  <TableRow key={`${r.pid}-${r.peer}`}>
                    <TableCell className='font-mono text-xs text-muted-foreground'>
                      {r.pid}
                    </TableCell>
                    <TableCell className='font-medium'>{r.comm}</TableCell>
                    <TableCell>
                      <span className='font-mono text-xs'>{r.peer}</span>
                    </TableCell>
                    <TableCell>
                      {r.asn ? (
                        <Badge variant='secondary' className='gap-1 font-mono text-xs'>
                          <Globe className='h-3 w-3' />
                          {r.asn.asn} {r.asn.cc}
                        </Badge>
                      ) : (
                        <span className='text-xs text-muted-foreground'>
                          {r.ip ? '未缓存' : '-'}
                        </span>
                      )}
                    </TableCell>
                    <TableCell className='text-right font-mono'>{r.tx_human}</TableCell>
                    <TableCell className='text-right font-mono'>{r.rx_human}</TableCell>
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
