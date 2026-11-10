import { useEffect } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { Dashboard } from "./Dashboard";
import { Setup } from "./Setup";
import { useStore, type Snapshot } from "./store";

const qc = new QueryClient();

function Shell() {
  const { snap, setSnap } = useStore();
  useEffect(() => {
    invoke<Snapshot>("get_snapshot").then(setSnap);
    const un = listen<Snapshot>("ta-snapshot", (e) => setSnap(e.payload));
    return () => {
      un.then((f) => f());
    };
  }, []);
  if (!snap) return <p className="p-6 text-muted-foreground">در حال بارگذاری…</p>;
  return snap.configured ? <Dashboard /> : <Setup />;
}

export function App() {
  return (
    <QueryClientProvider client={qc}>
      <Shell />
    </QueryClientProvider>
  );
}
