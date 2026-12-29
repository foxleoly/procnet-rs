import { createFileRoute } from '@tanstack/react-router'
import { Main } from '@/components/layout/main'
import { ApiSettingsView } from '@/features/procnet/api-settings-view'

export const Route = createFileRoute('/_authenticated/api-settings')({
  component: () => (
    <Main>
      <ApiSettingsView />
    </Main>
  ),
})
