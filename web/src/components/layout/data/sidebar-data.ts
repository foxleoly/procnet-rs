import {
  Activity,
  Globe,
  Network,
  Settings,
} from 'lucide-react'
import { type SidebarData } from '../types'

export const sidebarData: SidebarData = {
  user: {
    name: 'procnet',
    email: 'procnet-rs · 流量记账',
    avatar: '/avatars/shadcn.jpg',
  },
  teams: [
    {
      name: 'ProcNet',
      logo: Network,
      plan: '本机流量监控',
    },
  ],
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
        {
          title: 'IP 归属',
          url: '/asn',
          icon: Network,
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
      ],
    },
  ],
}
