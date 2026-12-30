import {
  Activity,
  Globe,
  Palette,
  Settings,
} from 'lucide-react'
import { type SidebarData } from '../types'

export const sidebarData: SidebarData = {
  navGroups: [
    {
      title: 'ProcNet',
      items: [
        {
          title: '流量概览',
          url: '/',
          icon: Activity,
        },
        {
          title: '进程 × 对端',
          url: '/peers',
          icon: Globe,
        },
      ],
    },
    {
      title: '设置',
      items: [
        {
          title: 'API 连接',
          url: '/api-settings',
          icon: Settings,
        },
        {
          title: '外观',
          url: '/settings/appearance',
          icon: Palette,
        },
      ],
    },
  ],
}
