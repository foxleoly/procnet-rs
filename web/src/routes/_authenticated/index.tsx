import { createFileRoute } from '@tanstack/react-router'
import { Main } from '@/components/layout/main'
import { TrafficView } from '@/features/procnet/traffic-view'

export const Route = createFileRoute('/_authenticated/')({
  component: () => (
    <Main>
      <TrafficView />
    </Main>
  ),
})
