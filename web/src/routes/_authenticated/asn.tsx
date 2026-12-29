import { createFileRoute } from '@tanstack/react-router'
import { Main } from '@/components/layout/main'
import { AsnView } from '@/features/procnet/asn-view'

export const Route = createFileRoute('/_authenticated/asn')({
  component: () => (
    <Main>
      <AsnView />
    </Main>
  ),
})
