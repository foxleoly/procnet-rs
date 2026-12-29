// IP → ASN 查询（/api/asn），私网本地过滤不外发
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
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Loader2, Search, ShieldCheck } from 'lucide-react'
import { procnetApi, AsnRow } from '@/lib/procnet-api'
import { ApiErrorBanner, PageHeader } from './common'

export function AsnView() {
  const [input, setInput] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const [rows, setRows] = useState<AsnRow[] | null>(null)

  const run = (ips?: string) => {
    const q = (ips ?? input).trim()
    if (!q) return
    setLoading(true)
    setError(null)
    procnetApi
      .asn(q)
      .then((r) => {
        setRows(r.rows)
        setLoading(false)
      })
      .catch((e) => {
        setError(e)
        setLoading(false)
      })
  }

  return (
    <>
      <PageHeader
        title='IP 归属'
        desc='缓存 → 在线降级链；私网/保留地址本地过滤，绝不外发'
      />
      <Card className='mb-4'>
        <CardHeader>
          <CardTitle>批量查询（逗号分隔）</CardTitle>
        </CardHeader>
        <CardContent>
          <div className='flex gap-2'>
            <Input
              placeholder='如 1.1.1.1, 8.8.8.8, 192.168.1.1'
              value={input}
              onChange={(e) => setInput(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && run()}
            />
            <Button onClick={() => run()} disabled={loading || !input.trim()}>
              {loading ? (
                <Loader2 className='h-4 w-4 animate-spin' />
              ) : (
                <Search className='h-4 w-4' />
              )}
              查询
            </Button>
          </div>
        </CardContent>
      </Card>

      {error && <ApiErrorBanner error={error} retry={() => run()} />}

      {rows && (
        <Card>
          <CardHeader>
            <CardTitle>结果</CardTitle>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>IP</TableHead>
                  <TableHead>ASN / 组织</TableHead>
                  <TableHead>国家</TableHead>
                  <TableHead>来源</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.map((r) => (
                  <TableRow key={r.ip}>
                    <TableCell className='font-mono text-xs'>{r.ip}</TableCell>
                    <TableCell>
                      {r.private ? (
                        <Badge variant='secondary' className='gap-1'>
                          <ShieldCheck className='h-3 w-3' /> 内网/保留（本地过滤）
                        </Badge>
                      ) : r.asn ? (
                        <span className='font-mono text-xs'>
                          {r.asn.asn} {r.asn.org}
                        </span>
                      ) : (
                        <span className='text-xs text-muted-foreground'>查不到</span>
                      )}
                    </TableCell>
                    <TableCell>
                      {r.private ? '-' : r.asn?.cc || '-'}
                    </TableCell>
                    <TableCell className='text-xs text-muted-foreground'>
                      {r.source || r.note || '-'}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}
    </>
  )
}
