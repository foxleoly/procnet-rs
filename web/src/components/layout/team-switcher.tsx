import * as React from 'react'
import { ChevronsUpDown, Network, Plus } from 'lucide-react'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  useSidebar,
} from '@/components/ui/sidebar'
import {
  getApiConfig,
  procnetApi,
  setApiConfig,
  type ApiConfig,
} from '@/lib/procnet-api'

type Host = ApiConfig & { name: string }
const HOSTS_KEY = 'procnet.hosts'

function hostName(base: string) {
  try {
    return new URL(base).host
  } catch {
    return base
  }
}

function hostBase(base: string) {
  return base || window.location.origin
}

function getHosts(): Host[] {
  const current = getApiConfig()
  let stored: Host[] = []
  try {
    const parsed: unknown = JSON.parse(localStorage.getItem(HOSTS_KEY) ?? '[]')
    if (Array.isArray(parsed)) {
      stored = parsed.filter(
        (host): host is Host =>
          typeof host === 'object' &&
          host !== null &&
          typeof host.name === 'string' &&
          typeof host.base === 'string' &&
          typeof host.token === 'string',
      )
    }
  } catch {
    stored = []
  }
  const hosts = new Map<string, Host>()
  for (const host of [...stored, { ...current, name: current.base ? hostName(current.base) : '本机' }]) {
    hosts.set(hostBase(host.base), host)
  }
  if (!hosts.has(window.location.origin)) {
    hosts.set(window.location.origin, { base: '', token: '', name: '本机' })
  }
  return [...hosts.values()]
}

function activeHost(hosts: Host[], config: ApiConfig): Host | undefined {
  return hosts.find(
    (host) => hostBase(host.base) === hostBase(config.base),
  )
}

export function TeamSwitcher() {
  const { isMobile } = useSidebar()
  const [config, setConfig] = React.useState(getApiConfig)
  const [hosts, setHosts] = React.useState(() => getHosts())
  const [open, setOpen] = React.useState(false)
  const [address, setAddress] = React.useState('')
  const [token, setToken] = React.useState('')
  const [testing, setTesting] = React.useState(false)
  const [error, setError] = React.useState<string | null>(null)
  const selected = activeHost(hosts, config)
  const label = selected?.name ?? (config.base ? hostName(config.base) : '本机')

  const addHost = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    setTesting(true)
    setError(null)
    try {
      const raw = address.trim()
      const base = /^https?:\/\//i.test(raw)
        ? raw.replace(/\/+$/, '')
        : `http://${raw}`
      const parsed = new URL(base)
      if (
        !parsed.hostname ||
        parsed.username ||
        !['http:', 'https:'].includes(parsed.protocol)
      ) {
        throw new Error('请输入有效的主机 IP 或地址')
      }
      const next = { base: parsed.origin, token: token.trim() }
      await procnetApi.verifyHost(next)
      const host = { ...next, name: hostName(next.base) }
      const updated = [...getHosts().filter((item) => hostBase(item.base) !== host.base), host]
      localStorage.setItem(HOSTS_KEY, JSON.stringify(updated))
      setApiConfig(next)
      setHosts(updated)
      setConfig(next)
      setOpen(false)
      setAddress('')
      setToken('')
      window.location.reload()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause))
    } finally {
      setTesting(false)
    }
  }

  const selectHost = (host: Host) => {
    const currentHosts = getHosts()
    const next = currentHosts.find((item) => hostBase(item.base) === hostBase(host.base)) ?? host
    localStorage.setItem(HOSTS_KEY, JSON.stringify(currentHosts))
    setApiConfig(next)
    setConfig(next)
    window.location.reload()
  }

  return (
    <>
      <SidebarMenu>
        <SidebarMenuItem>
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <SidebarMenuButton
                size='lg'
                className='data-[state=open]:bg-sidebar-accent data-[state=open]:text-sidebar-accent-foreground'
              >
                <div className='flex aspect-square size-8 items-center justify-center rounded-lg bg-sidebar-primary text-sidebar-primary-foreground'>
                  <Network className='size-4' />
                </div>
                <div className='grid flex-1 text-start text-sm leading-tight'>
                  <span className='truncate font-semibold'>{label}</span>
                  <span className='truncate text-xs'>ProcNet host</span>
                </div>
                <ChevronsUpDown className='ms-auto' />
              </SidebarMenuButton>
            </DropdownMenuTrigger>
            <DropdownMenuContent
              className='w-(--radix-dropdown-menu-trigger-width) min-w-56 rounded-lg'
              align='start'
              side={isMobile ? 'bottom' : 'right'}
              sideOffset={4}
            >
              <DropdownMenuLabel className='text-xs text-muted-foreground'>
                Hosts
              </DropdownMenuLabel>
              {hosts.map((host) => (
                <DropdownMenuItem
                  key={host.base}
                  onSelect={() => selectHost(host)}
                  className='gap-2 p-2'
                >
                  <Network className='size-4 shrink-0' />
                  <span className='truncate'>{host.name}</span>
                  {selected?.base === host.base && (
                    <span className='ms-auto text-xs text-muted-foreground'>当前</span>
                  )}
                </DropdownMenuItem>
              ))}
              {hosts.length > 0 && <DropdownMenuSeparator />}
              <DropdownMenuItem
                className='gap-2 p-2'
                onSelect={(event) => {
                  event.preventDefault()
                  setError(null)
                  setOpen(true)
                }}
              >
                <div className='flex size-6 items-center justify-center rounded-md border bg-background'>
                  <Plus className='size-4' />
                </div>
                <div className='font-medium'>Add host</div>
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </SidebarMenuItem>
      </SidebarMenu>

      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className='sm:max-w-md'>
          <form onSubmit={(event) => void addHost(event)}>
            <DialogHeader className='text-start'>
              <DialogTitle>Add host</DialogTitle>
              <DialogDescription>
                Connect to another machine running procnet and verify its API token.
              </DialogDescription>
            </DialogHeader>
            <div className='grid gap-4 py-5'>
              <div className='grid gap-2'>
                <Label htmlFor='procnet-host-address'>IP address</Label>
                <Input
                  id='procnet-host-address'
                  placeholder='192.168.1.20:8787'
                  value={address}
                  onChange={(event) => setAddress(event.target.value)}
                  autoComplete='url'
                  required
                />
              </div>
              <div className='grid gap-2'>
                <Label htmlFor='procnet-host-token'>API token</Label>
                <Input
                  id='procnet-host-token'
                  type={['pass', 'word'].join('')}
                  placeholder='Paste the host API token'
                  value={token}
                  onChange={(event) => setToken(event.target.value)}
                  autoComplete='off'
                  required
                />
              </div>
              {error && (
                <p role='alert' className='text-sm text-destructive'>
                  {error}
                </p>
              )}
            </div>
            <DialogFooter>
              <Button type='button' variant='outline' onClick={() => setOpen(false)}>
                Cancel
              </Button>
              <Button type='submit' disabled={testing}>
                {testing ? 'Connecting…' : 'Add host'}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </>
  )
}
