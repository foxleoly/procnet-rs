import { createFileRoute } from '@tanstack/react-router'
import { Main } from '@/components/layout/main'
import { PeersView } from '@/features/procnet/peers-view'

export const Route = createFileRoute('/_authenticated/peers')({
  validateSearch: (search: Record<string, unknown>): { pid?: number } => {
    const { pid } = search
    return typeof pid === 'number' && Number.isSafeInteger(pid) && pid > 0
      ? { pid }
      : {}
  },
  component: function PeersPage() {
    const { pid } = Route.useSearch()
    return (
      <Main>
        <PeersView key={pid} initialPid={pid} />
      </Main>
    )
  },
})
