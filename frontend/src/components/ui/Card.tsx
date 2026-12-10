import type { ReactNode } from 'react'

interface CardProps {
  title?: ReactNode
  subtitle?: ReactNode
  actions?: ReactNode
  footer?: ReactNode
  flush?: boolean
  className?: string
  children: ReactNode
  /** Heading level for the title; defaults to h2. */
  headingLevel?: 'h2' | 'h3'
  labelledBy?: string
}

export function Card({
  title,
  subtitle,
  actions,
  footer,
  flush = false,
  className,
  children,
  headingLevel = 'h2',
  labelledBy,
}: CardProps) {
  const Heading = headingLevel
  return (
    <section className={['card', className ?? ''].filter(Boolean).join(' ')} aria-labelledby={labelledBy}>
      {(title || actions) && (
        <header className="card__header">
          <div>
            {title && (
              <Heading className="card__title" id={labelledBy}>
                {title}
              </Heading>
            )}
            {subtitle && <p className="card__subtitle">{subtitle}</p>}
          </div>
          {actions && <div className="row">{actions}</div>}
        </header>
      )}
      <div className={flush ? 'card__body card__body--flush' : 'card__body'}>{children}</div>
      {footer && <footer className="card__footer">{footer}</footer>}
    </section>
  )
}
