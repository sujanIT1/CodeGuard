import type { ReactNode } from "react";
import { useAuth } from "./AuthContext";
import LoginPage from "./LoginPage";

export default function RequireLogin({ children }: { children: ReactNode }) {
  const { user, loading } = useAuth();
  if (loading) return <p className="page label" style={{ paddingTop: "var(--s5)" }}>Checking session…</p>;
  if (!user) return <LoginPage />;
  return <>{children}</>;
}