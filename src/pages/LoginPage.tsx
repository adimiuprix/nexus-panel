import { Navigate, useLocation, useNavigate } from 'react-router';
import { LoginView } from '../components/LoginView';
import { useNexus } from '../context/NexusContext';
import { getSavedPanelRoute } from '../routes/navConfig';

export default function LoginPage() {
  const { state, authLoading, authStatus, setAuthenticatedUser } = useNexus();
  const navigate = useNavigate();
  const location = useLocation();
  const from =
    (location.state as { from?: string } | null)?.from || getSavedPanelRoute() || '/';

  if (state.currentUser) {
    return <Navigate to={from} replace />;
  }

  return (
    <LoginView
      authLoading={authLoading}
      setupRequired={authStatus.setupRequired}
      envPasscodeConfigured={authStatus.envPasscodeConfigured}
      defaultEmail={authStatus.defaultEmail}
      onAuthenticated={async (user, token) => {
        await setAuthenticatedUser(user, token);
        navigate(from, { replace: true });
      }}
    />
  );
}
