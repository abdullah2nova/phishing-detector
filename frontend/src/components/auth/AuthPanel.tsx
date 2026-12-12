import { useId, type ReactNode } from 'react'
import { useI18n } from '../../i18n/i18n'
import { localizeError, type ApiError } from '../../services/api/errors'
import { Notice } from '../ui/Notice'

interface AuthPanelProps {
  title: string
  description?: ReactNode
  children: ReactNode
  footer?: ReactNode
}

/** The single bordered panel every sign-in page is built from. */
export function AuthPanel({ title, description, children, footer }: AuthPanelProps) {
  const titleId = useId()
  return (
    <section className="auth-panel" aria-labelledby={titleId}>
      <header className="auth-panel__header">
        <h1 id={titleId} className="auth-panel__title">
          {title}
        </h1>
        {description && <p className="auth-panel__description">{description}</p>}
      </header>
      <div className="auth-panel__body">{children}</div>
      {footer && <footer className="auth-panel__footer">{footer}</footer>}
    </section>
  )
}

/**
 * A failed form submission. The message is the server's own user-facing
 * text; the request ID is added for server faults so they can be traced.
 */
export function FormError({ error, children }: { error: ApiError | undefined; children?: ReactNode }) {
  const i18n = useI18n()
  if (!error) return null
  const traceable = error.requestId && (error.kind !== 'http' || (error.status ?? 0) >= 500)
  return (
    <Notice tone="danger" role="alert">
      {localizeError(error, i18n)}
      {traceable && (
        <>
          {' '}
          <span className="subtle">
            {i18n.t('Request ID')} <code>{error.requestId}</code>
          </span>
        </>
      )}
      {children}
    </Notice>
  )
}
