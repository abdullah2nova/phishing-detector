import type { KeyboardEvent } from 'react'

interface ToggleOption<T extends string | number> {
  value: T
  label: string
}

interface ToggleGroupProps<T extends string | number> {
  label: string
  options: readonly ToggleOption<T>[]
  value: T
  onChange: (value: T) => void
}

/** Single-choice segmented control implemented as an ARIA radio group. */
export function ToggleGroup<T extends string | number>({ label, options, value, onChange }: ToggleGroupProps<T>) {
  function handleKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    if (!['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown'].includes(event.key)) return
    event.preventDefault()
    const index = options.findIndex((option) => option.value === value)
    const step = event.key === 'ArrowLeft' || event.key === 'ArrowUp' ? -1 : 1
    const next = options[(index + step + options.length) % options.length]
    onChange(next.value)
    const buttons = event.currentTarget.querySelectorAll<HTMLButtonElement>('[role="radio"]')
    buttons[(index + step + options.length) % options.length]?.focus()
  }

  return (
    <div className="toggle-group" role="radiogroup" aria-label={label} onKeyDown={handleKeyDown}>
      {options.map((option) => {
        const checked = option.value === value
        return (
          <button
            key={String(option.value)}
            type="button"
            role="radio"
            aria-checked={checked}
            tabIndex={checked ? 0 : -1}
            className="toggle-group__item"
            onClick={() => onChange(option.value)}
          >
            {option.label}
          </button>
        )
      })}
    </div>
  )
}
