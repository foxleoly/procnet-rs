import { type LinkProps } from '@tanstack/react-router'
import { type LucideIcon } from 'lucide-react'

type NavItem = {
  title: string
  url: NonNullable<LinkProps['to']>
  icon: LucideIcon
}

export type NavGroup = {
  title: string
  items: NavItem[]
}

export type SidebarData = {
  navGroups: NavGroup[]
}
