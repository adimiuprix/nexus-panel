import { Navigate, useLocation, useNavigate } from 'react-router';
import { LoginView } from '../components/LoginView';
import { useNexus } from '../context/NexusContext';

export default function LoginPage() {
  const { state, setAuthenticatedUser } = useNexus();
  const navigate = useNavigate();
  const location = useLocation();
  const from =
    (location.state as { from?: string } | null)?.from || '/';

  if (state.currentUser) {
    return <Navigate to={from} replace />;
  }

  return (
    <LoginView
      onAuthenticated={(user) => {
        setAuthenticatedUser(user);
        navigate(from, { replace: true });
      }}
    />
  );
}
