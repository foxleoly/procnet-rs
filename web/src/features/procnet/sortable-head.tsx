import type { ReactNode } from 'react'
import { ArrowDown, ArrowUp, ArrowUpDown } from 'lucide-react'
import { TableHead } from '@/components/ui/table'

import type { TableSort } from './sort-rows'

export function SortableHead<Key extends string>({
  column,
  sort,
  onSort,
  numeric,
  title,
  children,
}: {
  column: Key
  sort: TableSort<Key>
  onSort: (sort: TableSort<Key>) => void
  numeric?: boolean
  title?: string
  children: ReactNode
}) {
  const direction = sort.key === column ? sort.direction : undefined
  const Icon =
    direction === 'ascending'
      ? ArrowUp
      : direction === 'descending'
        ? ArrowDown
        : ArrowUpDown
  return (
    <TableHead
      aria-sort={direction}
      className={numeric ? 'text-right' : undefined}
      title={title}
    >
      <button
        type='button'
        className='inline-flex items-center gap-1.5 rounded-sm py-1 hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring'
        onClick={() =>
          onSort({
            key: column,
            direction:
              direction === 'ascending' || (!direction && numeric)
                ? 'descending'
                : 'ascending',
          })
        }
      >
        {children}
        <Icon aria-hidden='true' className='size-3.5' />
      </button>
    </TableHead>
  )
}

