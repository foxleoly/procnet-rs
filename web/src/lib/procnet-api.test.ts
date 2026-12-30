import { createElement } from 'react'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { page } from 'vitest/browser'
import { render } from 'vitest-browser-react'
import { TeamSwitcher } from '@/components/layout/team-switcher'
import { SidebarProvider } from '@/components/ui/sidebar'
import { getApiConfig, setApiConfig, type ApiConfig } from './procnet-api'

const hostsKey = 'procnet.hosts'
const tokenKey = 'procnet.apiToken'
const storageKeys = ['procnet.apiBase', tokenKey, hostsKey]
const firstHost = {
  name: 'first.example.test',
  base: 'https://first.example.test',
  token: 'fixture-first',
}
const secondHost = {
  name: 'second.example.test',
  base: 'https://second.example.test',
  token: 'fixture-second',
}

describe('ProcNet host switching', () => {
  let savedStorage: Map<string, string | null>
  let navigation: AbortController
  let reloads: number

  beforeEach(() => {
    savedStorage = new Map(
      storageKeys.map((key) => [key, localStorage.getItem(key)])
    )
    for (const key of storageKeys) localStorage.removeItem(key)

    reloads = 0
    navigation = new AbortController()
    window.navigation.addEventListener(
      'navigate',
      (event) => {
        if (event.navigationType !== 'reload') return
        // Keep Vitest's browser frame alive while observing the requested reload.
        event.preventDefault()
        reloads += 1
      },
      { signal: navigation.signal }
    )
  })

  afterEach(() => {
    navigation.abort()
    for (const [key, value] of savedStorage) {
      if (value === null) localStorage.removeItem(key)
      else localStorage.setItem(key, value)
    }
  })

  async function switchHost(name: string, config: ApiConfig) {
    const expectedReloads = reloads + 1
    const screen = await render(
      createElement(SidebarProvider, null, createElement(TeamSwitcher))
    )
    await page.getByRole('button', { name: /ProcNet host/ }).click()
    await page.getByRole('menuitem', { name, exact: true }).click()
    await expect.poll(() => reloads).toBe(expectedReloads)
    expect(getApiConfig()).toEqual(config)
    await screen.unmount()
  }

  it('restores the token for each selected host across mounts', async () => {
    localStorage.setItem(hostsKey, JSON.stringify([firstHost, secondHost]))

    const { name: firstName, ...firstConfig } = firstHost
    const { name: secondName, ...secondConfig } = secondHost
    await switchHost(firstName, firstConfig)
    const updatedFirstConfig = setApiConfig({ token: 'fixture-first-updated' })
    expect(updatedFirstConfig).toEqual({
      base: firstConfig.base,
      token: 'fixture-first-updated',
    })
    await switchHost(secondName, secondConfig)
    await switchHost(firstName, updatedFirstConfig)
    await switchHost('本机', { base: '', token: '' })
  })

  it('restores a legacy same-origin token after switching to a remote host', async () => {
    const localConfig = { base: '', token: 'fixture-legacy-local' }
    localStorage.setItem(tokenKey, localConfig.token)
    localStorage.setItem(hostsKey, JSON.stringify([firstHost]))

    expect(getApiConfig()).toEqual(localConfig)
    const { name, ...remoteConfig } = firstHost
    await switchHost(name, remoteConfig)
    await switchHost('本机', localConfig)
  })

  it('opens the add-host dialog and closes the host menu', async () => {
    await render(
      createElement(SidebarProvider, null, createElement(TeamSwitcher))
    )
    await page.getByRole('button', { name: /ProcNet host/ }).click()
    await page.getByRole('menuitem', { name: 'Add host' }).click()

    const dialog = page.getByRole('dialog', { name: 'Add host' })
    await expect
      .element(dialog.getByRole('textbox', { name: 'IP address' }))
      .toBeVisible()
    await dialog.getByRole('button', { name: 'Cancel' }).click()
    await expect.element(dialog).not.toBeInTheDocument()
    await expect
      .element(page.getByRole('button', { name: /ProcNet host/ }))
      .toHaveAttribute('aria-expanded', 'false')
  })
})
