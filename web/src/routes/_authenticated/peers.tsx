import { createFileRoute } from '@tanstack/react-router'
import { Main } from '@/components/layout/main'
import { PeersView } from '@/features/procnet/peers-view'

export const Route = createFileRoute('/_authenticated/peers')({
  component: () => (
    <Main>
      <PeersView />
    </Main>
  ),
})
