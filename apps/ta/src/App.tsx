import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import { ShieldAlert } from "lucide-react";
import { Button, Input, Label } from "@plcguard/ui";
import { Dashboard } from "./Dashboard";
import { Setup } from "./Setup";
import { useStore, type Snapshot } from "./store";

const qc = new QueryClient();

function TaAdminBanner({ isAdmin, os }: { isAdmin: boolean; os?: string }) {
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [pw, setPw] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  if (isAdmin) return null;

  const isLinux = os ? os === "linux" : navigator.userAgent.toLowerCase().includes("linux");

  const runElevate = async (password?: string) => {
    setBusy(true);
    setErr(null);
    try {
      await invoke("relaunch_elevated", { password: password ?? null });
    } catch (e) {
      setErr(String(e));
    }
    setBusy(false);
  };

  return (
    <div className="mx-auto max-w-6xl px-6 pt-4">
      <div className="rounded-lg border-2 border-warn bg-warn/10 p-3 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-start gap-2">
            <ShieldAlert className="mt-0.5 size-4 shrink-0 text-warn" />
            <div>
              <div className="font-bold text-warn">برنامه TA بدون دسترسی مدیر (Admin / Root) اجرا شده است</div>
              <p className="mt-0.5 text-muted-foreground">
                برای باز کردن خودکار پورت فایروال سیستم‌عامل (تا دانشجویان و سایر TAها بتوانند وصل شوند)، با دسترسی مدیر اجرا کنید.
              </p>
            </div>
          </div>
          {!drawerOpen && (
            <Button
              size="sm"
              variant="outline"
              disabled={busy}
              onClick={() => (isLinux ? setDrawerOpen(true) : runElevate())}
            >
              {busy ? "در حال بازکردن مجدد…" : "اجرا با دسترسی مدیر و بازکردن فایروال"}
            </Button>
          )}
        </div>
        {drawerOpen && isLinux && (
          <form
            className="mt-3 flex flex-wrap items-end gap-2 rounded-md border bg-card p-3"
            onSubmit={(e) => {
              e.preventDefault();
              if (!busy && pw) runElevate(pw);
            }}
          >
            <div className="min-w-52 flex-1">
              <Label>رمز عبور sudo لینوکس</Label>
              <Input
                type="password"
                dir="ltr"
                autoFocus
                placeholder="sudo password"
                value={pw}
                onChange={(e) => setPw(e.target.value)}
              />
            </div>
            <Button type="submit" size="sm" disabled={busy || !pw}>
              {busy ? "در حال اجرا با روت…" : "تأیید و اجرا با روت"}
            </Button>
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={busy}
              onClick={() => {
                setDrawerOpen(false);
                setPw("");
                setErr(null);
              }}
            >
              انصراف
            </Button>
          </form>
        )}
        {err && <p className="mt-2 rounded bg-danger/10 p-1.5 text-danger">{err}</p>}
      </div>
    </div>
  );
}

function Shell() {
  const { snap, setSnap } = useStore();
  const admin = useQuery({
    queryKey: ["ta-admin-status"],
    queryFn: () => invoke<{ is_admin: boolean; os: string; port: number }>("admin_status"),
    staleTime: Infinity,
  });

  useEffect(() => {
    invoke<Snapshot>("get_snapshot").then(setSnap);
    const un = listen<Snapshot>("ta-snapshot", (e) => setSnap(e.payload));
    return () => {
      un.then((f) => f());
    };
  }, []);
  if (!snap) return <p className="p-6 text-muted-foreground">در حال بارگذاری…</p>;
  return (
    <>
      <TaAdminBanner isAdmin={admin.data?.is_admin ?? true} os={admin.data?.os} />
      {snap.configured ? <Dashboard /> : <Setup />}
    </>
  );
}

export function App() {
  return (
    <QueryClientProvider client={qc}>
      <Shell />
    </QueryClientProvider>
  );
}
