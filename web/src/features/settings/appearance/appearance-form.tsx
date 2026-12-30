import { fonts } from '@/config/fonts'
import { useFont } from '@/context/font-provider'
import { useTheme } from '@/context/theme-provider'
import { Button, buttonVariants } from '@/components/ui/button'
import { cn } from '@/lib/utils'
import { toast } from 'sonner'

const themes = [
  { value: 'system', label: 'System' },
  { value: 'light', label: 'Light' },
  { value: 'dark', label: 'Dark' },
] as const

export function AppearanceForm() {
  const { font, setFont } = useFont()
  const { theme, setTheme } = useTheme()
  const selectClass = cn(buttonVariants({ variant: 'outline' }), 'w-48 justify-start font-normal capitalize')

  return (
    <form
      className='space-y-6'
      onSubmit={(event) => {
        event.preventDefault()
        const fields = new FormData(event.currentTarget)
        const nextFont = fonts.find((option) => option === fields.get('font'))
        const nextTheme = themes.find(({ value }) => value === fields.get('theme'))
        if (nextFont) setFont(nextFont)
        if (nextTheme) setTheme(nextTheme.value)
        toast.success('Preferences updated')
      }}
    >
      <label className='grid w-fit gap-2 text-sm font-medium'>
        Font
        <select key={font} name='font' defaultValue={font} className={selectClass}>
          {fonts.map((option) => <option key={option}>{option}</option>)}
        </select>
      </label>
      <label className='grid w-fit gap-2 text-sm font-medium'>
        Theme
        <select key={theme} name='theme' defaultValue={theme} className={selectClass}>
          {themes.map(({ value, label }) => <option key={value} value={value}>{label}</option>)}
        </select>
      </label>
      <Button type='submit'>Update preferences</Button>
    </form>
  )
}
