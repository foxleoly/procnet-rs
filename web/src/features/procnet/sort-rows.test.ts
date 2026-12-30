import { describe, expect, it } from 'vitest'
import { sortRows } from './sort-rows'

const rows = [
  { name: 'no sample', rate: null },
  { name: 'fast', rate: 100 },
  { name: 'negative', rate: -2 },
  { name: 'slow', rate: 2.5 },
  { name: 'unavailable', rate: undefined },
  { name: 'slower', rate: 2.05 },
  { name: 'tied', rate: 2.5 },
  { name: 'more negative', rate: -10 },
]

const originalOrder = rows.map((row) => row.name)

describe('sortRows', () => {
  it.each([
    ['ascending', ['more negative', 'negative', 'slower', 'slow', 'tied', 'fast']],
    ['descending', ['fast', 'slow', 'tied', 'slower', 'negative', 'more negative']],
  ] as const)(
    'ranks numeric values %s with missing values last',
    (direction, ranked) => {
      const sorted = sortRows(rows, (row) => row.rate, direction)

      expect(sorted.map((row) => row.name)).toEqual([
        ...ranked,
        'no sample',
        'unavailable',
      ])
      expect(rows.map((row) => row.name)).toEqual(originalOrder)
    }
  )
})
