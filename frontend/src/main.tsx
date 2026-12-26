import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './design/fonts'
import './design/tokens.css'
import './design/base.css'
import './design/app.css'
import Pages from './pages/Pages.tsx'
import DesignSystem from './design/DesignSystem.tsx'
import Shell from './Shell.tsx'
import { AuthProvider } from './auth/AuthContext.tsx'
import RequireLogin from './auth/RequireLogin.tsx'

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    {location.search.includes('design') ? (
      <DesignSystem />
    ) : (
      <AuthProvider>
        <RequireLogin>
          <Shell>
            <Pages/>
          </Shell>
        </RequireLogin>
      </AuthProvider>
    )}
  </StrictMode>,
)
