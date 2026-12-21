import { useEffect, useState, type ReactNode } from "react";
import { useAuth } from "./auth/AuthContext";
import AdminPage from "./admin/AdminPage";

function useHash() {
  const [hash, setHash] = useState(location.hash || "#/projects");
  useEffect(() => {
    const on = () => setHash(location.hash || "#/projects");
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return hash;
}

export default function Shell({ children }: { children: ReactNode }) {
  const { user, logout } = useAuth();
  const hash = useHash();
  const isAdmin = user?.role === "admin";
  const onAdmin = hash.startsWith("#/admin") && isAdmin; // non-admins always land on Projects

  useEffect(() => {
    document.title = (onAdmin ? "Admin" : "Projects") + " · CodeGuard";
  }, [onAdmin]);

  return (
    <>
      <a className="skip" href="#main">Skip to content</a>
      <header className="shell-bar">
        <div className="page shell-inner">
          <a className="wordmark" href="#/projects">CodeGuard</a>
          <nav aria-label="Main">
            <a href="#/projects" aria-current={!onAdmin ? "page" : undefined}>Projects</a>
            {isAdmin && <a href="#/admin" aria-current={onAdmin ? "page" : undefined}>Admin</a>}
          </nav>
          <div className="shell-user">
            <span>{user?.username}</span>
            <span className={"tag" + (isAdmin ? " tag-accent" : "")}>{user?.role}</span>
            <button className="btn" onClick={logout}>Log out</button>
          </div>
        </div>
      </header>
      <div id="main" tabIndex={-1}>{onAdmin ? <AdminPage /> : children}</div>
    </>
  );
}
