import { useEffect, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { tokenFromFragment } from '../utils/access'

/**
 * Take a one-time token from the URL fragment (#token=...), then remove it
 * from the address bar so it isn't left in view, in screenshots or in the
 * current history entry. The token itself lives in component state only.
 */
export function useFragmentToken(): string | null {
  const location = useLocation()
  const navigate = useNavigate()
  const [token] = useState(() => tokenFromFragment(location.hash))

  useEffect(() => {
    if (location.hash) navigate({ pathname: location.pathname, search: location.search }, { replace: true })
  }, [location.hash, location.pathname, location.search, navigate])

  return token
}
