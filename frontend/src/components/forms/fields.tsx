import { useId, useState, type InputHTMLAttributes, type ReactNode } from 'react'
import { useI18n } from '../../i18n/i18n'
import { Icon } from '../ui/Icon'

interface FieldProps extends Omit<InputHTMLAttributes<HTMLInputElement>, 'id' | 'className'> {
  label: string
  hint?: ReactNode
  error?: string | null
  mono?: boolean
}

function describedBy(...ids: (string | false | null | undefined)[]): string | undefined {
  return ids.filter(Boolean).join(' ') || undefined
}

function FieldMessages({ hint, hintId, error, errorId }: { hint?: ReactNode; hintId: string; error?: string | null; errorId: string }) {
  return (
    <>
      {hint && (
        <span id={hintId} className="field__hint">
          {hint}
        </span>
      )}
      {error && (
        <p id={errorId} className="field__error" role="alert">
          <Icon name="alert" size={14} />
          {error}
        </p>
      )}
    </>
  )
}

/** A labelled input with an optional hint and an announced error. */
export function TextField({ label, hint, error, mono = false, ...input }: FieldProps) {
  const id = useId()
  const hintId = `${id}-hint`
  const errorId = `${id}-error`
  return (
    <div className="field">
      <label className="field__label" htmlFor={id}>
        {label}
      </label>
      <input
        id={id}
        className={mono ? 'input input--mono' : 'input'}
        aria-invalid={error ? true : undefined}
        aria-describedby={describedBy(hint !== undefined && hintId, error && errorId)}
        {...input}
      />
      <FieldMessages hint={hint} hintId={hintId} error={error} errorId={errorId} />
    </div>
  )
}

/**
 * Password input with a show/hide toggle. The toggle keeps one accessible
 * name and reports its state with aria-pressed.
 */
export function PasswordField({ label, hint, error, ...input }: Omit<FieldProps, 'type' | 'mono'>) {
  const id = useId()
  const hintId = `${id}-hint`
  const errorId = `${id}-error`
  const [visible, setVisible] = useState(false)
  const { t, lang } = useI18n()
  return (
    <div className="field">
      <label className="field__label" htmlFor={id}>
        {label}
      </label>
      <div className="password-input">
        <input
          id={id}
          className="input"
          type={visible ? 'text' : 'password'}
          autoCapitalize="none"
          autoCorrect="off"
          spellCheck={false}
          aria-invalid={error ? true : undefined}
          aria-describedby={describedBy(hint !== undefined && hintId, error && errorId)}
          {...input}
        />
        <button
          type="button"
          className="password-input__toggle"
          aria-label={t('Show {field}', { field: lang === 'en' ? label.toLowerCase() : label })}
          aria-pressed={visible}
          aria-controls={id}
          onClick={() => setVisible((current) => !current)}
        >
          <Icon name="eye" size={16} />
        </button>
      </div>
      <FieldMessages hint={hint} hintId={hintId} error={error} errorId={errorId} />
    </div>
  )
}

/** Email inputs are left-to-right even inside right-to-left text. */
export function EmailField(props: Omit<FieldProps, 'type'>) {
  return (
    <TextField
      type="email"
      inputMode="email"
      autoComplete="email"
      autoCapitalize="none"
      spellCheck={false}
      dir="ltr"
      maxLength={254}
      {...props}
    />
  )
}
