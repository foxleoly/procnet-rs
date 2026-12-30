// procnet 本地 API 客户端。
// 配置存 localStorage：apiBase（空 = 同源，即页面由 procnet 二进制自身服务时）+ token。
// 首次打开可用 URL 参数引导：?api=http://192.168.x.x:8787&token=<tok>。

export interface Health {
  ok: boolean
  app: string
  version: string
  auth: string
  db: string
  now: number
  latest_ts: number
  latest_age_sec: number | null
  traffic_rows: number
}

export interface TrafficRow {
  pid: number
  comm: string
  tx_bytes: number
  rx_bytes: number
  total_bytes: number
  tx_human: string
  rx_human: string
  total_human: string
}

interface TrafficResp {
  since_sec: number
  pid: number
  now: number
  rows: TrafficRow[]
}

export interface AsnInfo {
  asn: string
  org: string
  cc: string
  source?: string
  fetched?: number
}

export interface PeerRow {
  pid: number
  comm: string
  peer: string
  protocol?: 'TCP' | 'UDP' | null
  ip: string
  port: number | null
  domain?: string | null
  target_ip?: string | null
  destination_source?: string | null
  asn: AsnInfo | null
  tx_bytes: number
  rx_bytes: number
  total_bytes: number
  tx_human: string
  rx_human: string
  total_human: string
}

interface PeersResp {
  since_sec: number
  pid: number
  top: number
  now: number
  rows: PeerRow[]
}

export interface PeerIpTraffic {
  total_bytes: number
  rows: { ip: string; total_bytes: number }[]
}

export interface AsnRow {
  ip: string
  private: boolean
  asn: { asn: string; org: string; cc: string } | null
  source?: string
  note?: string
}

interface AsnResp {
  rows: AsnRow[]
}

const LS_BASE = 'procnet.apiBase'
const LS_TOKEN = 'procnet.apiToken'

export interface ApiConfig {
  base: string
  token: string
}

function readUrlBootstrap(): void {
  // ?api= / ?token= 一次性引导（其他端打开本机页面时传参）
  const q = new URLSearchParams(window.location.search)
  let changed = false
  const api = q.get('api')
  if (api !== null) {
    localStorage.setItem(LS_BASE, api.replace(/\/+$/, ''))
    changed = true
  }
  const tok = q.get('token')
  if (tok !== null) {
    localStorage.setItem(LS_TOKEN, tok)
    changed = true
  }
  if (changed) {
    // 清掉查询串，避免 token 留在地址栏/历史里
    const u = new URL(window.location.href)
    u.searchParams.delete('api')
    u.searchParams.delete('token')
    window.history.replaceState({}, '', u.toString())
  }
}

export function getApiConfig(): ApiConfig {
  readUrlBootstrap()
  return {
    base: localStorage.getItem(LS_BASE) ?? '',
    token: localStorage.getItem(LS_TOKEN) ?? '',
  }
}

export function setApiConfig(cfg: Partial<ApiConfig>): ApiConfig {
  if (cfg.base !== undefined) {
    localStorage.setItem(LS_BASE, cfg.base.replace(/\/+$/, ''))
  }
  if (cfg.token !== undefined) {
    localStorage.setItem(LS_TOKEN, cfg.token)
  }
  return getApiConfig()
}

export function clearApiConfig(): void {
  localStorage.removeItem(LS_BASE)
  localStorage.removeItem(LS_TOKEN)
}

class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

async function get<T>(
  path: string,
  params?: Record<string, string | number | undefined>,
  { base, token }: ApiConfig = getApiConfig(),
): Promise<T> {
  const u = new URL(path, base || window.location.origin)
  if (params) {
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== '') u.searchParams.set(k, String(v))
    }
  }
  const headers: Record<string, string> = {}
  if (token) headers['Authorization'] = `Bearer ${token}`
  let res: Response
  try {
    res = await fetch(u.toString(), { headers })
  } catch (e) {
    throw new ApiError(0, `连不上 ${u.origin}（服务没起？网络不通？） ${String(e)}`)
  }
  if (!res.ok) {
    let msg = `${res.status}`
    try {
      const j = (await res.json()) as { error?: string }
      if (j.error) msg = j.error
    } catch {
      // 非 JSON 响应体
    }
    if (res.status === 401) {
      msg = '401 未授权——在 API 设置里填 token（procnet api token new 生成）'
    }
    throw new ApiError(res.status, msg)
  }
  return (await res.json()) as T
}

export const procnetApi = {
  verifyHost: async (config: ApiConfig) => {
    const health = await get<Health>('/api/health', undefined, config)
    await get<TrafficResp>('/api/traffic', { since: 1 }, config)
    return health
  },
  freshness: () => get<Pick<Health, 'latest_age_sec'>>('/api/health', { count: 0 }),
  traffic: (opts?: { since?: number; pid?: number }) =>
    get<TrafficResp>('/api/traffic', {
      since: opts?.since,
      pid: opts?.pid || undefined,
    }),
  peers: (opts?: { since?: number; pid?: number; pidPrefix?: string; name?: string; top?: number }) =>
    get<PeersResp>('/api/peers', {
      since: opts?.since,
      pid: opts?.pid || undefined,
      pid_prefix: opts?.pidPrefix,
      name: opts?.name,
      top: opts?.top,
    }),
  peerIps: (since: number) => get<PeerIpTraffic>('/api/peer-ips', { since }),
  asn: (ips: string) => get<AsnResp>('/api/asn', { ip: ips }),
}

export { ApiError }
