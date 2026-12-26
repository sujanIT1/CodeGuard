import { useEffect, useState } from "react";

/** Tiny hash router: #/projects, #/projects/12, #/admin. Anything else means the projects list. */
export type Route =
  | { name: "projects" }
  | { name: "project"; id: number }
  | { name: "admin" };

export function parseRoute(hash: string): Route {
  const parts = hash.replace(/^#\/?/, "").split("/").filter(Boolean);
  if (parts[0] === "admin") return { name: "admin" };
  if (parts[0] === "projects" && /^\d+$/.test(parts[1] ?? "")) return { name: "project", id: Number(parts[1]) };
  return { name: "projects" };
}

export const projectHref = (id: number) => `#/projects/${id}`;

export function useRoute(): Route {
  const [hash, setHash] = useState(location.hash);
  useEffect(() => {
    const on = () => setHash(location.hash);
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return parseRoute(hash);
}