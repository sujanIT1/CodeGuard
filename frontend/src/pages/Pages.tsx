import App from "../App";
import { useRoute } from "../router";
import ProjectsPage from "./ProjectsPage";

/** Chooses the page for the current address. (The admin page is chosen by the Shell.) */
export default function Pages() {
  const route = useRoute();
  if (route.name === "project") return <App key={route.id} projectId={route.id} />;
  return <ProjectsPage />;
}