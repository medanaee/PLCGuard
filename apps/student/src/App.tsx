import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { QueryClient, QueryClientProvider, useMutation, useQuery } from "@tanstack/react-query";
import { Badge, Button, Card, CardContent, CardHeader, CardTitle, Input, Label, cn } from "@plcguard/ui";
import { Lock, ShieldAlert, ShieldCheck, Wifi, WifiOff, XCircle } from "lucide-react";
import { useStore, type UiState } from "./store";

const qc = new QueryClient();
const ID_RE = /^81\d{7}$/;

const phaseLabel: Record<UiState["phase"], string> = {
  waiting: "در انتظار اتصال به TA",
  pending: "منتظر شروع آزمون",
  running: "آزمون در حال برگزاری",
  paused: "آزمون موقتاً متوقف شده",
  ended: "آزمون پایان یافته",
};

// ------------------------------------------------------------------ notices

type CloseResult = { killed: string[]; failed: string[]; proxy_disabled: boolean };

/** Big, impossible-to-miss notice shown while something has to be closed. */
function Banner({
  items,
  title,
  body,
  kind,
  onClosed,
}: {
  items: string[];
  title: string;
  body: string;
  kind: "vpn" | "ai" | "vm";
  onClosed?: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<string | null>(null);
  if (items.length === 0) return null;

  const closeAll = async () => {
    setBusy(true);
    setNote(null);
    try {
      const res = await invoke<CloseResult>("close_unauthorized", { kind });
      if (res.failed.length > 0) {
        setNote(`بستن بعضی موارد نیاز به دسترسی مدیر یا بستن دستی دارد: ${res.failed.join("، ")}`);
      } else if (res.killed.length === 0 && !res.proxy_disabled) {
        setNote("برخی موارد (مثل آداپتور تونل یا سرویس پس‌زمینه) باید دستی قطع شوند.");
      }
      onClosed?.();
    } catch (e) {
      setNote(String(e));
    }
    setBusy(false);
  };

  return (
    <div className="rounded-lg border-2 border-danger bg-danger/10 p-5 text-center">
      <ShieldAlert className="mx-auto mb-2 size-12 text-danger" />
      <h2 className="text-xl font-bold text-danger">{title}</h2>
      <p className="mt-2 text-base font-semibold">همین حالا آن را کاملاً ببندید</p>
      <p className="mt-1 text-xs text-muted-foreground">{body}</p>
      <ul className="num mt-3 space-y-1 text-start text-xs" dir="rtl">
        {items.map((i) => (
          <li key={i} className="rounded bg-danger/10 px-2 py-1">{i}</li>
        ))}
      </ul>
      <Button variant="danger" size="sm" className="mt-3 w-full" disabled={busy} onClick={closeAll}>
        <XCircle className="size-4" />
        {busy ? "در حال بستن…" : "بستن خودکار برنامه‌های غیرمجاز"}
      </Button>
      {note && <p className="mt-2 text-xs text-danger">{note}</p>}
    </div>
  );
}

function VmGuestBanner({ reason }: { reason: string | null }) {
  if (!reason) return null;
  return (
    <div className="rounded-lg border-2 border-danger bg-danger/10 p-5 text-center">
      <ShieldAlert className="mx-auto mb-2 size-12 text-danger" />
      <h2 className="text-xl font-bold text-danger">اجرا روی ماشین مجازی (VM) مجاز نیست</h2>
      <p className="mt-2 text-sm font-semibold">این سیستم داخل ماشین مجازی شناسایی شد و امکان اتصال وجود ندارد.</p>
      <p className="mt-1 text-xs text-muted-foreground">
        لطفاً برنامه را مستقیماً روی سیستم‌عامل اصلی لپ‌تاپ اجرا کنید.
      </p>
      <div className="num mt-3 rounded bg-danger/10 px-2 py-1 text-xs text-danger" dir="ltr">
        {reason}
      </div>
    </div>
  );
}

const VPN_BODY = "اتصال را قطع کنید و برنامه‌ی VPN/پروکسی را از کار بیندازید. تا بسته نشود نمی‌توانید ادامه دهید. اگر در طول آزمون دوباره روشن شود، به TA گزارش می‌شود.";
const AI_BODY = "برنامه‌های هوش مصنوعی و ایجنت کدنویسی (مثل Claude Code، Cursor، Antigravity، Ollama) را کاملاً ببندید. اجرای آن‌ها در طول آزمون به TA گزارش می‌شود.";
const VM_BODY = "ماشین مجازی و شبیه‌ساز (VirtualBox، VMware، WSL، Docker، BlueStacks …) را کاملاً ببندید. اجرای آن‌ها در طول آزمون به TA گزارش می‌شود.";

function Notices({ vpn, ai, vm, onClosed }: { vpn: string[]; ai: string[]; vm: string[]; onClosed?: () => void }) {
  return (
    <>
      <Banner items={vpn} title="VPN یا پروکسی روشن است" body={VPN_BODY} kind="vpn" onClosed={onClosed} />
      <Banner items={ai} title="نرم‌افزار agentic باز است" body={AI_BODY} kind="ai" onClosed={onClosed} />
      <Banner items={vm} title="نرم‌افزار VM باز است" body={VM_BODY} kind="vm" onClosed={onClosed} />
    </>
  );
}

// -------------------------------------------------------------------- setup

function Setup() {
  const found = useQuery({
    queryKey: ["findings"],
    queryFn: () => invoke<{ vpn: string[]; ai: string[]; vm: string[]; vm_guest: string | null }>("vpn_status"),
    refetchInterval: 4000,
  });
  const vpnItems = found.data?.vpn ?? [];
  const aiItems = found.data?.ai ?? [];
  const vmItems = found.data?.vm ?? [];
  const vmGuest = found.data?.vm_guest ?? null;
  const [room, setRoom] = useState(() => localStorage.getItem("room") ?? "");
  const [sid, setSid] = useState(() => localStorage.getItem("sid") ?? "");
  const [manual, setManual] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const setStarted = useStore((s) => s.setStarted);

  const start = useMutation({
    mutationFn: () =>
      invoke("start_session", { roomCode: room.trim(), studentId: sid.trim(), manual: manual.split(/[\s,]+/).filter(Boolean) }),
    onSuccess: () => {
      localStorage.setItem("room", room.trim());
      localStorage.setItem("sid", sid.trim());
      setStarted(true);
    },
    onError: (e) => setErr(String(e)),
  });
  const clean = !vmGuest && vpnItems.length === 0 && aiItems.length === 0 && vmItems.length === 0;
  const valid = ID_RE.test(sid.trim()) && room.trim().replace(/-/g, "").length >= 8 && clean;

  return (
    <div className="space-y-3">
      <VmGuestBanner reason={vmGuest} />
      <Notices vpn={vpnItems} ai={aiItems} vm={vmItems} onClosed={() => found.refetch()} />
      <Card>
        <CardHeader>
          <CardTitle>ورود به آزمون</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div>
            <Label>کد اتاق (از TA بگیرید)</Label>
            <Input className="num text-center tracking-widest" dir="ltr" maxLength={9} placeholder="XXXX-XXXX" value={room} onChange={(e) => setRoom(e.target.value.toUpperCase())} />
          </div>
          <div>
            <Label>شماره دانشجویی</Label>
            <Input className="num text-center" dir="ltr" placeholder="81XXXXXXX" maxLength={9} value={sid} onChange={(e) => setSid(e.target.value.replace(/\D/g, ""))} />
          </div>
          <details className="text-xs text-muted-foreground">
            <summary className="cursor-pointer">آدرس دستی TA (اگر خودکار پیدا نشد)</summary>
            <Input className="num mt-2" dir="ltr" placeholder="192.168.1.20:47820" value={manual} onChange={(e) => setManual(e.target.value)} />
          </details>
          {err && <p className="text-xs text-danger">{err}</p>}
          <Button className="w-full" size="lg" disabled={!valid || start.isPending} onClick={() => start.mutate()}>
            شروع
          </Button>
        </CardContent>
      </Card>
    </div>
  );
}

// ----------------------------------------------------------------- firewall

function FirewallCard({ s }: { s: UiState }) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const dirty = s.vpn.length + s.ai.length + s.vm.length > 0;

  const enable = async () => {
    setBusy(true);
    setErr(null);
    try {
      await invoke("enable_firewall");
    } catch (e) {
      setErr(String(e));
    }
    setBusy(false);
  };

  if (s.firewall === "on") {
    const failed = s.selftest === "failed";
    return (
      <Card className={failed ? "border-2 border-danger" : "border-ok"}>
        <CardContent className="space-y-2 py-3">
          <div className="flex items-center gap-3">
            <Lock className={cn("size-6 shrink-0", failed ? "text-danger" : "text-ok")} />
            <div>
              <div className={cn("font-semibold", failed ? "text-danger" : "text-ok")}>
                {failed ? "محافظت فعال شد ولی تست موفق نبود" : "محافظت فعال است"}
              </div>
              <p className="text-xs text-muted-foreground">
                همه‌ی ارتباط‌ها بسته است؛ فقط TA و سایت‌های مجاز باز است. با بستن برنامه یا پایان آزمون، اینترنت خودکار برمی‌گردد.
              </p>
            </div>
          </div>
          {s.selftest === "running" && <p className="text-xs text-muted-foreground">در حال تست: گوگل، GPT و یک آدرس دیگر باید بسته باشند و سایت مجاز باز…</p>}
          {s.selftest === "ok" && <p className="rounded bg-ok/10 p-2 text-xs text-ok">✓ تست موفق: {s.selftest_detail}</p>}
          {failed && (
            <div className="space-y-2 rounded border border-danger bg-danger/10 p-2 text-xs">
              <p className="num font-semibold text-danger">{s.selftest_detail}</p>
              <p>این مشکل به TA اطلاع داده شد. اگر برطرف نمی‌شود، <b>حالت آفلاین</b> را درخواست کنید.</p>
              <div className="flex gap-2">
                <Button size="sm" variant="outline" onClick={() => invoke("run_selftest")}>تست مجدد</Button>
                <Button size="sm" onClick={() => invoke("request_offline", { reason: s.selftest_detail ?? "" })} disabled={s.offline_requested}>
                  {s.offline_requested ? "درخواست ارسال شد" : "درخواست حالت آفلاین"}
                </Button>
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    );
  }
  // during the exam an off firewall is as red as a VPN
  const hot = s.phase === "running" && s.accepted && !s.finished;
  return (
    <Card className={hot || s.firewall === "error" ? "border-2 border-danger bg-danger/10" : "border-primary"}>
      <CardHeader>
        <CardTitle className={hot ? "text-lg text-danger" : ""}>{hot ? "فایروال خاموش است — همین حالا روشنش کنید" : "فعال‌سازی محافظت شبکه"}</CardTitle>
        <Badge tone={hot || s.firewall === "error" ? "danger" : "warn"}>{s.firewall === "error" ? "خطا" : "غیرفعال"}</Badge>
      </CardHeader>
      <CardContent className="space-y-3">
        <p className="text-xs text-muted-foreground">
          با زدن دکمه، اینترنت این لپ‌تاپ جز ارتباط با TA و سایت‌های مجاز قطع می‌شود. تا پایان آزمون باید فعال بماند.
        </p>
        {s.allowlist.length > 0 && (
          <p className="num text-xs" dir="ltr">
            {s.allowlist.join("  ·  ")}
          </p>
        )}
        {!s.is_admin && (
          <div className="rounded-md bg-warn/10 p-2 text-xs text-warn">
            برنامه با دسترسی مدیر اجرا نشده است.
            <Button size="sm" variant="outline" className="mr-2" onClick={() => invoke("relaunch_elevated")}>
              اجرای دوباره با دسترسی مدیر
            </Button>
          </div>
        )}
        {(err || s.firewall_error) && <p className="num rounded bg-danger/10 p-2 text-xs text-danger">{err ?? s.firewall_error}</p>}
        <Button className="w-full" size="lg" disabled={busy || !s.accepted || dirty || s.phase === "ended"} onClick={enable}>
          {busy ? "در حال فعال‌سازی…" : "فعال‌سازی"}
        </Button>
        {dirty && <p className="text-xs text-danger">ابتدا موارد قرمز بالا را ببندید.</p>}
      </CardContent>
    </Card>
  );
}

// ------------------------------------------------------------------ offline

function OfflineCard({ s }: { s: UiState }) {
  const [err, setErr] = useState<string | null>(null);
  const run = async (cmd: string, args?: Record<string, unknown>) => {
    setErr(null);
    try {
      await invoke(cmd, args);
    } catch (e) {
      setErr(String(e));
    }
  };

  if (s.offline_log_path) {
    return (
      <Card className="border-ok">
        <CardContent className="space-y-1 py-3 text-xs">
          <div className="font-semibold text-ok">پایان آزمون آفلاین — لاگ رمزگذاری و ذخیره شد</div>
          <div className="num text-muted-foreground" dir="ltr">{s.offline_log_path}</div>
          <p>همین که به شبکه وصل شوید (اپ را باز نگه دارید)، لاگ خودکار برای TA ارسال می‌شود.</p>
        </CardContent>
      </Card>
    );
  }
  if (s.offline_active) {
    const on = s.offline_checks;
    return (
      <Card className={on.length ? "border-danger" : "border-ok"}>
        <CardHeader>
          <CardTitle>حالت آفلاین در جریان است</CardTitle>
          <Badge tone={on.length ? "danger" : "ok"}>{on.length ? "هنوز روشن است" : "همه خاموش ✓"}</Badge>
        </CardHeader>
        <CardContent className="space-y-2 text-xs">
          {on.length > 0 && (
            <ul className="space-y-1">
              {on.map((x) => <li key={x} className="rounded bg-danger/10 px-2 py-1 text-danger">{x} — خاموشش کنید</li>)}
            </ul>
          )}
          <p className="text-muted-foreground">وای‌فای، اترنت و بلوتوث باید تا پایان آزمون خاموش بماند؛ وضعیت مرتب بررسی و ثبت می‌شود.</p>
          {err && <p className="text-danger">{err}</p>}
          <Button variant="danger" className="w-full" onClick={() => confirm("آزمون تمام شد؟ لاگ بسته و ذخیره می‌شود.") && run("finish_offline")}>
            پایان آزمون و ذخیره‌ی لاگ
          </Button>
        </CardContent>
      </Card>
    );
  }
  if (s.offline_allowed) {
    return (
      <Card className="border-primary">
        <CardHeader><CardTitle>حالت آفلاین تأیید شد</CardTitle></CardHeader>
        <CardContent className="space-y-2 text-xs">
          <p>اول <b>وای‌فای، اترنت و بلوتوث</b> را خاموش کنید، بعد دکمه را بزنید.</p>
          {err && <p className="text-danger">{err}</p>}
          <Button className="w-full" onClick={() => run("start_offline")}>شروع حالت آفلاین</Button>
        </CardContent>
      </Card>
    );
  }
  if (s.offline_requested) {
    return (
      <Card>
        <CardContent className="py-3 text-xs text-muted-foreground">درخواست حالت آفلاین ارسال شد؛ منتظر تأیید TA باشید…</CardContent>
      </Card>
    );
  }
  if ((s.firewall === "on" && s.selftest !== "failed") || !s.accepted) return null;
  return (
    <div className="text-center">
      <button className="text-xs text-muted-foreground underline" onClick={() => run("request_offline", { reason: s.firewall_error ?? "" })}>
        محافظت شبکه کار نمی‌کند؟ درخواست حالت آفلاین
      </button>
    </div>
  );
}

// ------------------------------------------------------------------- status

function Status({ s }: { s: UiState }) {
  const online = s.tas.some((t) => t.connected);
  return (
    <div className="space-y-3">
      <Notices vpn={s.vpn ?? []} ai={s.ai ?? []} vm={s.vm ?? []} />
      <Card>
        <CardHeader>
          <CardTitle>{s.exam_name || "آزمون"}</CardTitle>
          <Badge tone={s.finished ? "neutral" : s.phase === "running" ? "ok" : s.phase === "paused" ? "warn" : "info"}>{phaseLabel[s.phase]}</Badge>
        </CardHeader>
        <CardContent className="space-y-2">
          <div className="flex items-center gap-2">
            {online ? <Wifi className="size-4 text-ok" /> : <WifiOff className="size-4 text-danger" />}
            <span>{online ? "متصل به TA" : "ارتباط با TA برقرار نیست"}</span>
            {s.offline_secs > 0 && !s.offline_active && <span className="num mr-auto text-xs text-warn">{s.offline_secs}s</span>}
          </div>
          {s.reject_reason && <p className="rounded bg-danger/10 p-2 text-danger">{s.reject_reason}</p>}
          {s.phase === "paused" && (
            <p className="rounded bg-warn/10 p-2 text-xs text-warn">
              آزمون موقتاً توسط TA متوقف شده است. فایروال غیرفعال شد و در صورت نیاز می‌توانید برنامه را ببندید؛ هیچ تخلف یا غیبتی ثبت نمی‌شود. با از سرگیری آزمون دوباره متصل شوید.
            </p>
          )}
          {s.accepted && !s.finished && s.phase !== "paused" && <p className="text-xs text-muted-foreground">شماره شما تأیید شد؛ برنامه را تا پایان آزمون باز نگه دارید.</p>}
          {s.finished && <p className="rounded bg-ok/10 p-2 text-ok">آزمون پایان یافت. گزارش ارسال شد و می‌توانید برنامه را ببندید.</p>}
        </CardContent>
      </Card>

      {s.overlay && (
        <p className="rounded-md border border-danger bg-danger/10 p-3 text-danger">
          {s.overlay === "offline" ? "ارتباط شما بیش از حد مجاز قطع بوده است." : s.overlay === "firewall" ? "فایروال خاموش شد یا روشن نیست." : s.overlay === "network" ? "شبکه‌ای که با آن وارد شدید عوض شد یا قطع شد (وای‌فای دیگر، خاموش شدن، یا اتصال جدید)." : "تخلف شناسایی شد."} این وضعیت فقط توسط TA برطرف می‌شود.
        </p>
      )}

      {!s.finished && s.phase !== "paused" && !s.offline_active && !s.offline_log_path && <FirewallCard s={s} />}
      {!s.finished && s.phase !== "paused" && <OfflineCard s={s} />}

      <Card>
        <CardHeader>
          <CardTitle>TAها</CardTitle>
          <span className="num text-xs text-muted-foreground">
            {s.tas.filter((t) => t.connected).length}/{s.tas.length}
          </span>
        </CardHeader>
        <CardContent className="space-y-1.5 py-2">
          {s.tas.length === 0 && <p className="text-xs text-muted-foreground">در جستجوی TA در شبکه…</p>}
          {s.tas.map((t) => (
            <div key={t.addr} className="flex items-center gap-2 text-xs">
              <span className={cn("size-2 rounded-full", t.connected ? "bg-ok" : "bg-danger")} />
              <span>{t.name || "—"}</span>
              <span className="num mr-auto text-muted-foreground">{t.addr}</span>
            </div>
          ))}
        </CardContent>
      </Card>

      {s.violations > 0 && (
        <Card>
          <CardContent className="space-y-1 py-2 text-xs">
            <div className="flex justify-between">
              <span>موارد گزارش‌شده</span>
              <span className="num">{s.violations}</span>
            </div>
            {s.last_violation && <div className="num text-muted-foreground">{s.last_violation}</div>}
          </CardContent>
        </Card>
      )}
    </div>
  );
}

function Shell() {
  const { started, state, setState, setStarted } = useStore();
  useEffect(() => {
    invoke<UiState | null>("get_state").then((s) => {
      if (s) {
        setStarted(true);
        setState(s);
      }
    });
    const un = listen<UiState>("student-state", (e) => setState(e.payload));
    return () => {
      un.then((f) => f());
    };
  }, []);

  return (
    <main className="mx-auto flex min-h-full max-w-md flex-col gap-3 p-4">
      <header className="flex items-center gap-2">
        <ShieldCheck className="size-5 text-primary" />
        <h1 className="text-base font-semibold">PLCGuard</h1>
        <span className="mr-auto text-xs text-muted-foreground">نسخه دانشجو</span>
      </header>
      {started && state ? <Status s={state} /> : started ? <p className="text-muted-foreground">در حال اتصال…</p> : <Setup />}
    </main>
  );
}

export function App() {
  return (
    <QueryClientProvider client={qc}>
      <Shell />
    </QueryClientProvider>
  );
}
