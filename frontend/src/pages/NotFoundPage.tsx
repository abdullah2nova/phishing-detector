import { Link } from 'react-router-dom'
import { Card } from '../components/ui/Card'
import { EmptyState } from '../components/ui/StateViews'

export function NotFoundPage() {
  return (
    <Card>
      <EmptyState
        icon="search"
        title="Page not found"
        action={
          <Link className="btn btn--primary btn--sm" to="/">
            Back to dashboard
          </Link>
        }
      >
        The page you requested does not exist.
      </EmptyState>
    </Card>
  )
}
