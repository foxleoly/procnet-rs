// API 设置：base URL + token（localStorage），连通测试
import { useState } from 'react'
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Separator } from '@/components/ui/separator'
import { Badge } from '@/components/ui/badge'
import { Check, Loader2, PlugZap, Trash2 } from 'lucide-react'
import {
  getApiConfig,
  procnetApi,
  setApiConfig,
  clearApiConfig,
  Health,
} from '@/lib/procnet-api'
import { PageHeader } from './common'

export function ApiSettingsView() {
  const [base, setBase] = useState(() => getApiConfig().base)
  const [token, setToken] = useState(() => getApiConfig().token)
  const [testing, setTesting] = useState(false)
  const [result, setResult] = useState<Health | string | null>(null)

  const save = () => {
    setApiConfig({ base, token })
    setResult(null)
  }

  const test = (b?: string, t?: string) => {
    setTesting(true)
    setResult(null)
    // 用当前表单值测试（未存盘也生效）
    const saved = setApiConfig({ base: b ?? base, token: t ?? token })
    void saved
    procnetApi
      .health()
      .then((h) => setResult(h))
      .catch((e: unknown) =>
        setResult(e instanceof Error ? e.message : String(e)),
      )
      .finally(() => setTesting(false))
  }

  const erase = () => {
    clearApiConfig()
    setBase('')
    setToken('')
    setResult(null)
  }

  return (
    <>
      <PageHeader title='API 设置' desc='决定本页面连哪台 procnet API、用什么 token' />

      <Card className='max-w-2xl'>
        <CardHeader>
          <CardTitle>连接</CardTitle>
          <CardDescription>
            base 留空 = 与页面同源（页面由 procnet 二进制自身服务时）。其他端访问本机：
            填 <code>http://&lt;本机IP&gt;:&lt;端口&gt;</code> + token。
          </CardDescription>
        </CardHeader>
        <CardContent className='space-y-4'>
          <div className='space-y-2'>
            <Label htmlFor='api-base'>API base URL</Label>
            <Input
              id='api-base'
              placeholder='http://192.168.145.162:8787（空=同源）'
              value={base}
              onChange={(e) => setBase(e.target.value)}
            />
          </div>
          <div className='space-y-2'>
            <Label htmlFor='api-token'>Token</Label>
            <Input
              id='api-token'
              type='password'
              placeholder='procnet api token new 生成的 token（本机回环开放模式可留空）'
              value={token}
              onChange={(e) => setToken(e.target.value)}
            />
          </div>
          <div className='flex flex-wrap gap-2'>
            <Button onClick={save}>
              <Check className='h-4 w-4' /> 保存
            </Button>
            <Button variant='outline' onClick={() => test()} disabled={testing}>
              {testing ? (
                <Loader2 className='h-4 w-4 animate-spin' />
              ) : (
                <PlugZap className='h-4 w-4' />
              )}
              测试连接
            </Button>
            <Button variant='outline' onClick={erase}>
              <Trash2 className='h-4 w-4' /> 清除
            </Button>
          </div>

          <Separator />

          {result !== null &&
            (typeof result === 'string' ? (
              <Badge variant='destructive'>{result}</Badge>
            ) : (
              <div className='space-y-1 rounded-md bg-muted/40 p-3 text-xs'>
                <p>
                  <Badge variant='secondary'>OK</Badge>{' '}
                  {result.app} v{result.version} · 鉴权 {result.auth}
                </p>
                <p className='text-muted-foreground'>
                  库: {result.db} · 最新采集 {result.latest_age_sec === null ? '无数据' : `${result.latest_age_sec}s 前`} ·{' '}
                  {result.traffic_rows} 行
                </p>
              </div>
            ))}
        </CardContent>
      </Card>
    </>
  )
}
