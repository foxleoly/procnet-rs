// procnet 视图公共件：页头（刷新/自动刷新）、错误横幅、窗口选择器。

import { useEffect, useEffectEvent, type ReactNode } from 'react'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Button } from '@/components/ui/button'
import { Loader2, RefreshCw, Settings } from 'lucide-react'
import { useNavigate } from '@tanstack/react-router'
import { ApiError } from '@/lib/procnet-api'

export function PageHeader({
  title,
  desc,
  onRefresh,
  refreshing,
  refreshOptions,
}: {
  title: string
  desc?: string
  onRefresh?: () => void
  refreshing?: boolean
  refreshOptions?: ReactNode
}) {
  return (
    <div className='mb-4 flex flex-wrap items-center justify-between gap-2'>
      <div>
        <h1 className='text-2xl font-bold tracking-tight'>{title}</h1>
        {desc && <p className='text-sm text-muted-foreground'>{desc}</p>}
      </div>
      {onRefresh && (
        <div className='flex items-center gap-2'>
          <Button
            variant='outline'
            size='sm'
            onClick={onRefresh}
            disabled={refreshing}
          >
            {refreshing ? (
              <Loader2 className='h-4 w-4 animate-spin' />
            ) : (
              <RefreshCw className='h-4 w-4' />
            )}
            刷新
          </Button>
          {refreshOptions}
        </div>
      )}
    </div>
  )
}

export function ApiErrorBanner({
  error,
  retry,
}: {
  error: unknown
  retry?: () => void
}) {
  const nav = useNavigate()
  const msg =
    error instanceof ApiError ? error.message : (error as Error)?.message ?? String(error)
  const needToken =
    error instanceof ApiError && (error.status === 401 || error.status === 0)
  return (
    <Alert variant='destructive' className='mb-4'>
      <AlertTitle>
        {error instanceof ApiError && error.status === 401
          ? '未授权（401）'
          : error instanceof ApiError && error.status === 0
            ? '连不上 API'
            : `请求失败（${(error as ApiError).status ?? '?'}）`}
      </AlertTitle>
      <AlertDescription>
        <span className='break-all'>{msg}</span>
        <div className='mt-2 flex gap-2'>
          <Button size='sm' variant='outline' onClick={() => nav({ to: '/api-settings' })}>
            <Settings className='h-3.5 w-3.5' /> 去 API 设置
          </Button>
          {retry && (
            <Button size='sm' variant='outline' onClick={retry}>
              重试
            </Button>
          )}
        </div>
        {needToken && (
          <p className='mt-2 text-xs'>
            token 生成：<code>procnet api token new</code>；访问 URL 也可带{' '}
            <code>?api=…&amp;token=…</code> 一次性引导。
          </p>
        )}
      </AlertDescription>
    </Alert>
  )
}

export const WINDOW_OPTIONS = [
  { label: '1 小时', value: '3600' },
  { label: '6 小时', value: '21600' },
  { label: '24 小时', value: '86400' },
  { label: '7 天', value: '604800' },
]

export function WindowSelect({
  value,
  onChange,
}: {
  value: string
  onChange: (v: string) => void
}) {
  return (
    <Select value={value} onValueChange={onChange}>
      <SelectTrigger className='w-32'>
        <SelectValue />
      </SelectTrigger>
      <SelectContent>
        {WINDOW_OPTIONS.map((o) => (
          <SelectItem key={o.value} value={o.value}>
            {o.label}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  )
}

/**
 * 轮询 hook：enabled 时每 ms 毫秒执行一次 fn；deps 变化时立即重取一次
 * 每次执行使用最新提交的回调。
 */
export function usePolling(
  fn: () => void,
  ms: number,
  enabled: boolean,
  deps: readonly unknown[] = [],
) {
  const run = useEffectEvent(fn)
  useEffect(() => {
    run()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps)
  useEffect(() => {
    if (!enabled) return
    const id = setInterval(() => run(), ms)
    return () => clearInterval(id)
  }, [ms, enabled])
}
