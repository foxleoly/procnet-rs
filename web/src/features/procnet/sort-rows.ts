export type TableSort<Key extends string> = {
  key: Key
  direction: 'ascending' | 'descending'
}

const collator = new Intl.Collator(undefined, {
  numeric: true,
  sensitivity: 'base',
})

export function sortRows<Row>(
  rows: Row[],
  value: (row: Row) => string | number | null | undefined,
  direction: TableSort<string>['direction']
) {
  return rows.slice().sort((left, right) => {
    const a = value(left)
    const b = value(right)
    if (a == null) return b == null ? 0 : 1
    if (b == null) return -1
    const order =
      typeof a === 'number' && typeof b === 'number'
        ? a - b
        : collator.compare(String(a), String(b))
    return direction === 'ascending' ? order : -order
  })
}
