import { useEffect, useState } from "react";

const API = "http://127.0.0.1:8000";

export default function App() {
  const [status, setStatus] = useState("checking...");

  useEffect(() => {
    fetch(`${API}/health`)
      .then((r) => r.json())
      .then((d) => setStatus(d.status))
      .catch(() => setStatus("unreachable"));
  }, []);

  return (
    <div style={{ padding: 24, fontFamily: "sans-serif" }}>
      <h1>CODEGUARD</h1>
      <p>backend: {status}</p>
    </div>
  );
}
