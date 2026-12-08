import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { QueryClient, QueryClientProvider, useMutation, useQuery } from "@tanstack/react-query";
import { Badge, Button, Card, CardContent, CardHeader, CardTitle, ConfirmDialog, Input, Label, Markdown, cn } from "@plcguard/ui";
import { ArrowRight, Bell, Download, ExternalLink, FolderOpen, Lock, ShieldAlert, ShieldCheck, Trash2, Upload, Wifi, WifiOff, XCircle } from "lucide-react";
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
  onReport,
  reportedItems,
  rejectedItems,
}: {
  items: string[];
  title: string;
  body: string;
  kind: "vpn" | "ai" | "vm" | "device";
  onClosed?: () => void;
  onReport?: (category: "vpn" | "ai" | "vm" | "device", item: string) => Promise<void> | void;
  reportedItems?: [string, string][];
  rejectedItems?: [string, string, number][];
}) {
  const [busy, setBusy] = useState(false);
  const [reportingItem, setReportingItem] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  if (items.length === 0) return null;

  const isReported = (item: string) => (reportedItems ?? []).some(([c, it]) => c === kind && it === item);
  const isRejected = (item: string) => (rejectedItems ?? []).some(([c, it]) => c === kind && it === item);
  const hasBluetooth = kind === "device" && items.some((i) => i.startsWith("بلوتوث"));
  const hasCableOrUsb = kind === "device" && items.some((i) => !i.startsWith("بلوتوث"));
  const showManualCloseBtn = kind !== "device" || hasBluetooth;

  const closeAll = async () => {
    setBusy(true);
    setNote(null);
    try {
      const targetKind = kind === "device" ? "bluetooth" : kind;
      const res = await invoke<CloseResult>("close_unauthorized", { kind: targetKind });
      if (res.failed.length > 0) {
        setNote(`بستن بعضی موارد نیاز به دسترسی مدیر یا بستن دستی دارد: ${res.failed.join("، ")}`);
      } else if (res.killed.length === 0 && !res.proxy_disabled) {
        setNote(
          kind === "device"
            ? "خاموش کردن بلوتوث انجام نشد؛ لطفاً بلوتوث را دستی خاموش کنید."
            : "برخی موارد (مثل آداپتور تونل یا سرویس پس‌زمینه) باید دستی قطع شوند."
        );
      }
      onClosed?.();
    } catch (e) {
      setNote(String(e));
    }
    setBusy(false);
  };

  const handleReport = async (item: string) => {
    if (!onReport) return;
    setReportingItem(item);
    setNote(null);
    try {
      await onReport(kind, item);
    } catch (e) {
      setNote(String(e));
    }
    setReportingItem(null);
  };

  return (
    <div className="rounded-lg border-2 border-danger bg-danger/10 p-5 text-center">
      <ShieldAlert className="mx-auto mb-2 size-12 text-danger" />
      <h2 className="text-xl font-bold text-danger">{title}</h2>
      <p className="mt-2 text-base font-semibold">
        {hasCableOrUsb && !hasBluetooth ? "کابل گوشی یا فلش USB را همین حالا به‌صورت فیزیکی جدا کنید" : "همین حالا آن را کاملاً ببندید / قطع کنید"}
      </p>
      <p className="mt-1 text-xs text-muted-foreground">{body}</p>
      {hasCableOrUsb && (
        <p className="mt-1.5 rounded bg-danger/15 px-2.5 py-1 text-[11px] font-medium text-danger">
          انتقال داده از طریق کابل/فلش به‌صورت خودکار مسدود می‌شود، اما تا زمانی که آن را به‌صورت فیزیکی از لپ‌تاپ نکشید، هشدار و تخلف باقی می‌ماند.
        </p>
      )}
      <ul className="num mt-3 space-y-1.5 text-start text-xs" dir="rtl">
        {items.map((i) => {
          const already = isReported(i);
          const rejected = isRejected(i);
          return (
            <li key={i} className="flex flex-wrap items-center justify-between gap-2 rounded bg-danger/10 px-2.5 py-1.5">
              <span className="min-w-0 flex-1 break-all">{i}</span>
              {onReport && (
                <Button
                  size="sm"
                  variant="outline"
                  className={cn("h-6 px-2 text-[11px]", rejected && "border-danger/60 text-danger")}
                  disabled={already || rejected || reportingItem === i}
                  onClick={() => handleReport(i)}
                >
                  {rejected
                    ? "رد شد توسط TA"
                    : already
                      ? "گزارش شد — منتظر TA"
                      : reportingItem === i
                        ? "در حال ارسال…"
                        : "گزارش اشتباه برنامه"}
                </Button>
              )}
            </li>
          );
        })}
      </ul>
      {showManualCloseBtn && (
        <Button variant="danger" size="sm" className="mt-3 w-full" disabled={busy} onClick={closeAll}>
          <XCircle className="size-4" />
          {busy ? "در حال انجام…" : kind === "device" ? "خاموش کردن خودکار بلوتوث" : "بستن خودکار برنامه‌های غیرمجاز"}
        </Button>
      )}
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
const DEVICE_BODY = "بلوتوث باید کاملاً خاموش باشد و هیچ فلش USB، کابل گوشی (MTP/ADB) یا برنامه انتقال فایل محلی متصل نباشد.";

function Notices({
  vpn,
  ai,
  vm,
  devices,
  onClosed,
  onReport,
  reportedItems,
  rejectedItems,
}: {
  vpn: string[];
  ai: string[];
  vm: string[];
  devices?: string[];
  onClosed?: () => void;
  onReport?: (category: "vpn" | "ai" | "vm" | "device", item: string) => Promise<void> | void;
  reportedItems?: [string, string][];
  rejectedItems?: [string, string, number][];
}) {
  return (
    <>
      <Banner items={vpn} title="VPN یا پروکسی روشن است" body={VPN_BODY} kind="vpn" onClosed={onClosed} onReport={onReport} reportedItems={reportedItems} rejectedItems={rejectedItems} />
      <Banner items={ai} title="نرم‌افزار agentic باز است" body={AI_BODY} kind="ai" onClosed={onClosed} onReport={onReport} reportedItems={reportedItems} rejectedItems={rejectedItems} />
      <Banner items={vm} title="نرم‌افزار VM باز است" body={VM_BODY} kind="vm" onClosed={onClosed} onReport={onReport} reportedItems={reportedItems} rejectedItems={rejectedItems} />
      <Banner items={devices ?? []} title="بلوتوث، فلش USB یا کابل گوشی فعال است" body={DEVICE_BODY} kind="device" onClosed={onClosed} onReport={onReport} reportedItems={reportedItems} rejectedItems={rejectedItems} />
    </>
  );
}

/** Full-screen hard gate shown when the app is NOT running as Administrator (Windows) or Root (Linux). */
function AdminGate({ os }: { os?: string }) {
  const [pw, setPw] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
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
    <div className="flex flex-1 items-center justify-center py-8">
      <Card className="w-full max-w-md border-2 border-warn/70">
        <CardHeader className="text-center">
          <Lock className="mx-auto mb-2 size-11 text-warn" />
          <CardTitle className="text-lg">نیاز به اجرای برنامه با دسترسی مدیر</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <p className="text-center text-xs leading-relaxed text-muted-foreground">
            {isLinux
              ? "برنامه با دسترسی روت (Root) اجرا نشده است. برای شروع کار، رمز عبور sudo سیستم را وارد کنید تا برنامه با دسترسی کامل مجدداً اجرا شود."
              : "برنامه با دسترسی مدیر (Administrator) اجرا نشده است. برای ادامه، روی دکمه زیر کلیک کنید تا برنامه با دسترسی مدیر ریستارت شود."}
          </p>

          {isLinux ? (
            <form
              className="space-y-3"
              onSubmit={(e) => {
                e.preventDefault();
                if (!busy && pw) runElevate(pw);
              }}
            >
              <div>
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
              <Button type="submit" className="w-full" disabled={busy || !pw}>
                {busy ? "در حال نصب اکستنشن و راه‌اندازی مجدد با روت…" : "تأیید و اجرا با دسترسی روت"}
              </Button>
            </form>
          ) : (
            <Button className="w-full" disabled={busy} onClick={() => runElevate()}>
              {busy ? "در حال ریستارت با دسترسی مدیر…" : "اجرا با دسترسی مدیر (ریستارت برنامه)"}
            </Button>
          )}

          {err && <p className="rounded bg-danger/10 p-2 text-center text-xs text-danger">{err}</p>}
        </CardContent>
      </Card>
    </div>
  );
}

function AdminNotice({ isAdmin, os }: { isAdmin: boolean; os?: string }) {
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
    <div className="rounded-lg border-2 border-warn bg-warn/10 p-3.5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <div className="font-bold text-warn">برنامه با دسترسی مدیر (Admin / Root) اجرا نشده است</div>
          <p className="mt-0.5 text-muted-foreground">برای فعال‌سازی فایروال آزمون، برنامه باید با دسترسی مدیر باز شود.</p>
        </div>
        {!drawerOpen && (
          <Button
            size="sm"
            variant="outline"
            disabled={busy}
            onClick={() => (isLinux ? setDrawerOpen(true) : runElevate())}
          >
            {busy ? "در حال بازکردن مجدد…" : "اجرا با دسترسی مدیر"}
          </Button>
        )}
      </div>
      {drawerOpen && isLinux && (
        <form
          className="mt-3 space-y-2 rounded-md border bg-card p-3"
          onSubmit={(e) => {
            e.preventDefault();
            if (!busy) runElevate(pw);
          }}
        >
          <Label>رمز عبور sudo لینوکس را وارد کنید</Label>
          <Input
            type="password"
            dir="ltr"
            autoFocus
            placeholder="sudo password"
            value={pw}
            onChange={(e) => setPw(e.target.value)}
          />
          <div className="flex gap-2">
            <Button type="submit" size="sm" className="flex-1" disabled={busy || !pw}>
              {busy ? "در حال بررسی و اجرا با دسترسی روت…" : "تأیید و اجرا با دسترسی روت"}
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
          </div>
        </form>
      )}
      {err && <p className="mt-2 rounded bg-danger/10 p-1.5 text-danger">{err}</p>}
    </div>
  );
}

// -------------------------------------------------------------------- setup

function Setup() {
  const found = useQuery({
    queryKey: ["findings"],
    queryFn: () => invoke<{ vpn: string[]; ai: string[]; vm: string[]; devices: string[]; vm_guest: string | null; is_admin: boolean; os: string }>("vpn_status"),
    refetchInterval: 4000,
  });
  const vpnItems = found.data?.vpn ?? [];
  const aiItems = found.data?.ai ?? [];
  const vmItems = found.data?.vm ?? [];
  const deviceItems = found.data?.devices ?? [];
  const vmGuest = found.data?.vm_guest ?? null;
  const isAdmin = found.data?.is_admin ?? true;
  const os = found.data?.os;
  const [room, setRoom] = useState(() => localStorage.getItem("room") ?? "");
  const [sid, setSid] = useState(() => localStorage.getItem("sid") ?? "");
  const [sidConfirm, setSidConfirm] = useState("");
  const [manual, setManual] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const { setStarted, loginError, setLoginError } = useStore();

  const start = useMutation({
    mutationFn: () => {
      setErr(null);
      setLoginError(null);
      return invoke("start_session", { roomCode: room.trim(), studentId: sid.trim(), manual: manual.split(/[\s,]+/).filter(Boolean) });
    },
    onSuccess: () => {
      localStorage.setItem("room", room.trim());
      localStorage.setItem("sid", sid.trim());
      setStarted(true);
    },
    onError: (e) => setErr(String(e)),
  });
  const sidMatch = sid.trim() === sidConfirm.trim();
  const clean = !vmGuest && vpnItems.length === 0 && aiItems.length === 0 && vmItems.length === 0 && deviceItems.length === 0;
  const valid = ID_RE.test(sid.trim()) && sidMatch && room.trim().replace(/-/g, "").length >= 8 && clean;
  const shownErr = err ?? loginError;

  const reportBeforeJoin = async (category: "vpn" | "ai" | "vm" | "device", item: string) => {
    if (!ID_RE.test(sid.trim()) || room.trim().replace(/-/g, "").length < 8) {
      throw new Error("برای ارسال گزارش اشتباه به TA، ابتدا کد اتاق و شماره دانشجویی را در فرم پایین وارد کنید.");
    }
    await invoke("start_session", {
      roomCode: room.trim(),
      studentId: sid.trim(),
      manual: manual.split(/[\s,]+/).filter(Boolean),
    });
    localStorage.setItem("room", room.trim());
    localStorage.setItem("sid", sid.trim());
    await invoke("report_false_positive", { category, item, note: "گزارش قبل از شروع آزمون" });
    setStarted(true);
  };

  return (
    <div className="space-y-3">
      <AdminNotice isAdmin={isAdmin} os={os} />
      <VmGuestBanner reason={vmGuest} />
      <Notices vpn={vpnItems} ai={aiItems} vm={vmItems} devices={deviceItems} onClosed={() => found.refetch()} onReport={reportBeforeJoin} />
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
          <div>
            <Label>تکرار شماره دانشجویی (برای اطمینان دوباره تایپ کنید)</Label>
            <Input
              className="num text-center"
              dir="ltr"
              placeholder="81XXXXXXX"
              maxLength={9}
              value={sidConfirm}
              onPaste={(e) => e.preventDefault()}
              onChange={(e) => setSidConfirm(e.target.value.replace(/\D/g, ""))}
            />
            {sidConfirm.length > 0 && !sidMatch && (
              <p className="mt-1 text-xs text-danger">شماره دانشجویی و تکرار آن یکسان نیست</p>
            )}
          </div>
          <details className="text-xs text-muted-foreground">
            <summary className="cursor-pointer">آدرس دستی TA (اگر خودکار پیدا نشد)</summary>
            <Input className="num mt-2" dir="ltr" placeholder="192.168.1.20:47820" value={manual} onChange={(e) => setManual(e.target.value)} />
          </details>
          {shownErr && <p className="rounded bg-danger/10 p-2 text-xs font-medium text-danger">{shownErr}</p>}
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
  const dirty = s.vpn.length + s.ai.length + s.vm.length > 0;

  if (s.firewall === "on") {
    const failed = s.selftest === "failed";
    return (
      <Card className={failed ? "border-2 border-danger" : "border-ok"}>
        <CardContent className="space-y-2 py-3">
          <div className="flex items-center gap-3">
            <Lock className={cn("size-6 shrink-0", failed ? "text-danger" : "text-ok")} />
            <div>
              <div className={cn("font-semibold", failed ? "text-danger" : "text-ok")}>
                {failed ? "محافظت فعال شد ولی تست موفق نبود" : "محافظت شبکه فعال است"}
              </div>
              <p className="text-xs text-muted-foreground">
                همه‌ی ارتباط‌ها بسته است؛ فقط TA و سایت‌های مجاز باز است. با توقف موقت، پایان آزمون یا بستن برنامه، اینترنت خودکار برمی‌گردد.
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
  const hot = s.phase === "running" && s.accepted && !s.finished;
  return (
    <Card className={hot || s.firewall === "error" ? "border-2 border-danger bg-danger/10" : "border-primary/40"}>
      <CardHeader>
        <CardTitle className={hot ? "text-base text-danger" : ""}>
          {hot ? "در حال فعال‌سازی خودکار فایروال…" : "محافظت شبکه (خودکار)"}
        </CardTitle>
        <Badge tone={hot || s.firewall === "error" ? "danger" : "neutral"}>
          {s.firewall === "error" ? "خطا" : hot ? "در حال فعال‌سازی" : "آماده"}
        </Badge>
      </CardHeader>
      <CardContent className="space-y-2.5">
        <p className="text-xs text-muted-foreground">
          {hot
            ? "آزمون در حال برگزاری است و فایروال به‌صورت خودکار فعال می‌شود (نیازی به کلیک نیست). با پایان آزمون، توقف موقت یا بستن برنامه اینترنت خودکار برمی‌گردد."
            : "به محض شروع یا از سرگیری آزمون توسط TA، فایروال به‌صورت خودکار فعال می‌شود و فقط ارتباط با TA و سایت‌های مجاز باز می‌ماند."}
        </p>
        {s.allowlist.length > 0 && (
          <p className="num text-xs" dir="ltr">
            {s.allowlist.join("  ·  ")}
          </p>
        )}
        {!s.is_admin && <AdminNotice isAdmin={false} />}
        {s.firewall_error && <p className="num rounded bg-danger/10 p-2 text-xs text-danger">{s.firewall_error}</p>}
        {dirty && <p className="text-xs text-danger">ابتدا موارد قرمز بالا را ببندید.</p>}
      </CardContent>
    </Card>
  );
}

// ------------------------------------------------------------------ offline

function OfflineCard({ s }: { s: UiState }) {
  const [err, setErr] = useState<string | null>(null);
  const [confirmFinish, setConfirmFinish] = useState(false);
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
        <CardContent className="space-y-1.5 py-3 text-xs">
          <div className="font-semibold text-ok">پایان آزمون آفلاین — لاگ رمزگذاری و ذخیره شد</div>
          <div className="num text-muted-foreground" dir="ltr">{s.offline_log_path}</div>
          {s.offline_log_path && (
            <div className="flex flex-wrap gap-1.5 pt-1">
              <Button size="sm" variant="outline" onClick={() => invoke("open_file", { path: s.offline_log_path }).catch(() => {})}>
                <ExternalLink className="size-3.5" /> باز کردن فایل
              </Button>
              <Button size="sm" variant="outline" onClick={() => invoke("open_folder", { path: s.offline_log_path }).catch(() => {})}>
                <FolderOpen className="size-3.5" /> باز کردن پوشه
              </Button>
            </div>
          )}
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
          <Button variant="danger" className="w-full" onClick={() => setConfirmFinish(true)}>
            پایان آزمون و ذخیره‌ی لاگ
          </Button>
          <ConfirmDialog
            open={confirmFinish}
            onOpenChange={setConfirmFinish}
            title="پایان آزمون در حالت آفلاین"
            description="آزمون تمام شد؟ لاگ آفلاین بسته و ذخیره می‌شود."
            confirmText="پایان و ذخیره لاگ"
            variant="danger"
            onConfirm={() => run("finish_offline")}
          />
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

// ------------------------------------------------------------------ files

const STAGE_CHUNK = 512 * 1024;

function fmtSize(n: number) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

async function stageStudentFile(file: File): Promise<string> {
  const id = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
  let stagedPath = "";
  let offset = 0;
  let first = true;
  if (file.size === 0) {
    return invoke<string>("stage_file_chunk", { id, chunk: [], reset: true });
  }
  while (offset < file.size) {
    const slice = file.slice(offset, offset + STAGE_CHUNK);
    const bytes = Array.from(new Uint8Array(await slice.arrayBuffer()));
    stagedPath = await invoke<string>("stage_file_chunk", { id, chunk: bytes, reset: first });
    first = false;
    offset += STAGE_CHUNK;
  }
  return stagedPath;
}

function FilesCards({ s }: { s: UiState }) {
  const [dlBusy, setDlBusy] = useState<string | null>(null);
  const [dlAllMsg, setDlAllMsg] = useState<string | null>(null);
  const [dlAllFolder, setDlAllFolder] = useState<string | null>(null);
  const [downloadedById, setDownloadedById] = useState<Record<string, string>>({});
  const [lastDlPath, setLastDlPath] = useState<string | null>(null);
  const [ulBusy, setUlBusy] = useState(false);
  const [ulErr, setUlErr] = useState<string | null>(null);
  const [dlErr, setDlErr] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const fetchedRef = useRef(false);

  useEffect(() => {
    if (s.accepted && !fetchedRef.current) {
      fetchedRef.current = true;
      invoke("refresh_my_uploads").catch(() => {});
    }
  }, [s.accepted]);

  const onDownload = async (fileId: string) => {
    setDlBusy(fileId);
    setDlErr(null);
    setDlAllMsg(null);
    setDlAllFolder(null);
    try {
      const savedPath = await invoke<string>("download_file", { fileId });
      setDownloadedById((prev) => ({ ...prev, [fileId]: savedPath }));
      setLastDlPath(savedPath);
    } catch (e) {
      setDlErr(String(e));
    }
    setDlBusy(null);
  };

  const onDownloadAll = async () => {
    if (!s.shared_files?.length) return;
    setDlBusy("__all__");
    setDlErr(null);
    setDlAllMsg(null);
    setDlAllFolder(null);
    let ok = 0;
    let lastPath = "";
    try {
      for (const f of s.shared_files) {
        lastPath = await invoke<string>("download_file", { fileId: f.id });
        setDownloadedById((prev) => ({ ...prev, [f.id]: lastPath }));
        ok += 1;
      }
      const folder = lastPath.replace(/[\\/][^\\/]+$/, "");
      setLastDlPath(lastPath);
      setDlAllFolder(folder || lastPath);
      setDlAllMsg(`همه‌ی ${ok} فایل با موفقیت ذخیره شد در: ${folder}`);
    } catch (e) {
      setDlErr(`پس از ${ok} فایل خطا رخ داد: ${String(e)}`);
    }
    setDlBusy(null);
  };

  const onPickUpload = async (list: FileList | null) => {
    const f = list?.[0];
    if (!f) return;
    setUlErr(null);
    const maxMb = s.max_upload_mb || 20;
    if (f.size > maxMb * 1024 * 1024) {
      setUlErr(`حجم فایل (${fmtSize(f.size)}) بیشتر از سقف مجاز (${maxMb} مگابایت) است.`);
      if (fileRef.current) fileRef.current.value = "";
      return;
    }
    setUlBusy(true);
    try {
      const path = await stageStudentFile(f);
      await invoke("upload_file", { name: f.name, path });
    } catch (e) {
      setUlErr(String(e));
    }
    if (fileRef.current) fileRef.current.value = "";
    setUlBusy(false);
  };

  const onDeleteUpload = async (fileId: string) => {
    setUlErr(null);
    try {
      await invoke("delete_upload", { fileId });
    } catch (e) {
      setUlErr(String(e));
    }
  };

  if (!s.accepted) return null;
  const showDownloads = s.files_visible && (s.shared_files?.length ?? 0) > 0;
  const showUploads = s.uploads_open || (s.my_uploads?.length ?? 0) > 0;
  if (!showDownloads && !showUploads) return null;

  return (
    <>
      {showDownloads && (
        <Card>
          <CardHeader>
            <CardTitle>فایل‌های آزمون (دانلود)</CardTitle>
            <div className="flex items-center gap-2">
              <Badge tone="info">{s.shared_files.length} فایل</Badge>
              <Button size="sm" disabled={dlBusy !== null} onClick={onDownloadAll}>
                <Download className="size-3.5" /> {dlBusy === "__all__" ? "در حال دانلود همه…" : "دانلود همه"}
              </Button>
            </div>
          </CardHeader>
          <CardContent className="space-y-2 text-xs">
            <div className="divide-y rounded border">
              {s.shared_files.map((f) => {
                const saved = downloadedById[f.id];
                return (
                  <div key={f.id} className="flex flex-wrap items-center gap-2 px-2.5 py-1.5">
                    <span className="min-w-0 flex-1 truncate font-medium" dir="ltr" title={f.name}>{f.name}</span>
                    <span className="num text-muted-foreground">{fmtSize(f.size)}</span>
                    {saved && (
                      <>
                        <Button size="sm" variant="outline" onClick={() => invoke("open_file", { path: saved }).catch(() => {})}>
                          <ExternalLink className="size-3.5" /> باز کردن فایل
                        </Button>
                        <Button size="sm" variant="outline" onClick={() => invoke("open_folder", { path: saved }).catch(() => {})}>
                          <FolderOpen className="size-3.5" /> پوشه
                        </Button>
                      </>
                    )}
                    <Button size="sm" variant="outline" disabled={dlBusy !== null} onClick={() => onDownload(f.id)}>
                      <Download className="size-3.5" /> {dlBusy === f.id ? "…" : "دانلود"}
                    </Button>
                  </div>
                );
              })}
            </div>
            {dlAllMsg && (
              <div className="num space-y-1.5 rounded bg-ok/10 p-2 text-ok">
                <div>{dlAllMsg}</div>
                {dlAllFolder && (
                  <div className="flex flex-wrap gap-1.5">
                    {lastDlPath && s.shared_files.length === 1 && (
                      <Button size="sm" variant="outline" onClick={() => invoke("open_file", { path: lastDlPath }).catch(() => {})}>
                        <ExternalLink className="size-3.5" /> باز کردن فایل
                      </Button>
                    )}
                    <Button size="sm" variant="outline" onClick={() => invoke("open_folder", { path: dlAllFolder }).catch(() => {})}>
                      <FolderOpen className="size-3.5" /> باز کردن پوشه
                    </Button>
                  </div>
                )}
              </div>
            )}
            {s.dl_status && (
              <div className={cn("num space-y-1.5 rounded p-2", s.dl_status.phase === "error" ? "bg-danger/10 text-danger" : s.dl_status.phase === "done" ? "bg-ok/10 text-ok" : "bg-muted text-muted-foreground")}>
                <div>{s.dl_status.name}: {s.dl_status.detail}</div>
                {s.dl_status.phase === "done" && lastDlPath && (
                  <div className="flex flex-wrap gap-1.5">
                    <Button size="sm" variant="outline" onClick={() => invoke("open_file", { path: lastDlPath }).catch(() => {})}>
                      <ExternalLink className="size-3.5" /> باز کردن فایل
                    </Button>
                    <Button size="sm" variant="outline" onClick={() => invoke("open_folder", { path: lastDlPath }).catch(() => {})}>
                      <FolderOpen className="size-3.5" /> باز کردن پوشه
                    </Button>
                  </div>
                )}
              </div>
            )}
            {dlErr && <p className="text-danger">{dlErr}</p>}
          </CardContent>
        </Card>
      )}

      {showUploads && (
        <Card>
          <CardHeader>
            <CardTitle>آپلود فایل (رمزنگاری‌شده)</CardTitle>
            <Badge tone={s.uploads_open ? "ok" : "neutral"}>{s.uploads_open ? "باز" : "بسته"}</Badge>
          </CardHeader>
          <CardContent className="space-y-2 text-xs">
            <p className="text-muted-foreground">
              فایل شما به‌صورت رمزنگاری‌شده فقط برای TA ارسال می‌شود. سقف حجم هر فایل: <b className="num">{s.max_upload_mb || 20} MB</b>
            </p>
            {s.uploads_open && (
              <div>
                <input ref={fileRef} type="file" className="hidden" onChange={(e) => onPickUpload(e.target.files)} />
                <Button className="w-full" size="sm" disabled={ulBusy} onClick={() => fileRef.current?.click()}>
                  <Upload className="size-3.5" /> {ulBusy ? "در حال ارسال…" : "انتخاب و آپلود فایل"}
                </Button>
              </div>
            )}
            {s.ul_status && (
              <p className={cn("num rounded p-2", s.ul_status.phase === "error" ? "bg-danger/10 text-danger" : s.ul_status.phase === "done" ? "bg-ok/10 text-ok" : s.ul_status.phase === "queued" ? "bg-warn/10 text-warn" : "bg-muted text-muted-foreground")}>
                {s.ul_status.name}: {s.ul_status.detail}
              </p>
            )}
            {ulErr && <p className="rounded bg-danger/10 p-2 text-danger">{ulErr}</p>}
            {(s.my_uploads?.length ?? 0) > 0 && (
              <div className="divide-y rounded border">
                {s.my_uploads.map((u) => (
                  <div key={u.id} className="flex items-center gap-2 px-2.5 py-1.5">
                    <span className="min-w-0 flex-1 truncate" dir="ltr" title={u.name}>{u.name}</span>
                    <span className="num text-muted-foreground">{fmtSize(u.size)}</span>
                    {s.uploads_open && (
                      <Button size="sm" variant="outline" onClick={() => onDeleteUpload(u.id)} title="حذف و آپلود مجدد">
                        <Trash2 className="size-3.5 text-danger" />
                      </Button>
                    )}
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      )}
    </>
  );
}

function NotificationsCard({ s }: { s: UiState }) {
  const [zoom, setZoom] = useState<string | null>(null);
  const cardRef = useRef<HTMLDivElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const items = s.notifications ?? [];
  const latestId = items[0]?.id ?? "";

  // Auto-scroll notifications list to top whenever a new notification arrives.
  useEffect(() => {
    if (latestId && listRef.current) {
      listRef.current.scrollTo({ top: 0, behavior: "smooth" });
    }
  }, [latestId]);

  // When user clicks a Dynamic Island notification, bring NotificationsCard into view & scroll to top.
  useEffect(() => {
    const un = listen("focus-notifications", () => {
      cardRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
      listRef.current?.scrollTo({ top: 0, behavior: "smooth" });
    });
    return () => {
      un.then((f) => f());
    };
  }, []);

  // Escape key closes zoomed image.
  useEffect(() => {
    if (!zoom) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setZoom(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [zoom]);

  return (
    <div ref={cardRef}>
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-1.5">
            <Bell className="size-4 text-primary" /> نوتیفیکیشن‌ها و پیام‌های TA
          </CardTitle>
          <Badge tone={items.length > 0 ? "info" : "neutral"}>{items.length}</Badge>
        </CardHeader>
        <CardContent className="space-y-2 py-2">
          {items.length === 0 ? (
            <p className="text-xs text-muted-foreground">هنوز پیامی دریافت نشده است.</p>
          ) : (
            <div ref={listRef} className="max-h-96 space-y-2 overflow-y-auto pr-0.5">
              {items.map((n) => (
                <div key={n.id} className="rounded-md border bg-muted/40 p-3 text-xs space-y-2">
                  <div className="flex items-center justify-between gap-2 text-[11px] text-muted-foreground">
                    <span className="font-semibold text-primary">پیام TA</span>
                    <span className="num">{new Date(n.ts_ms).toLocaleTimeString("fa-IR", { hour12: false })}</span>
                  </div>
                  {n.text && <Markdown content={n.text} />}
                  {n.image && (
                    <div className="space-y-1">
                      <img
                        src={n.image}
                        alt="پیوست TA"
                        className="max-h-52 w-auto cursor-zoom-in rounded-md border object-contain transition-opacity hover:opacity-90"
                        onClick={() => setZoom(n.image)}
                        title="برای مشاهده در اندازه بزرگ کلیک کنید"
                      />
                      <div className="text-[10.5px] text-muted-foreground">برای بزرگ‌نمایی روی تصویر کلیک کنید</div>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
      {zoom && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/85 p-4 backdrop-blur-[2px]"
          onClick={() => setZoom(null)}
        >
          <button
            type="button"
            className="fixed left-4 top-4 rounded-full bg-card/90 px-3 py-1.5 text-xs font-semibold text-foreground border hover:bg-card"
            onClick={() => setZoom(null)}
          >
            بستن ✕
          </button>
          <img
            src={zoom}
            alt="بزرگ‌نمایی"
            className="max-h-[90vh] max-w-[94vw] rounded-lg border bg-black/40 object-contain"
            onClick={(e) => e.stopPropagation()}
          />
        </div>
      )}
    </div>
  );
}

// ------------------------------------------------------------------- status

function Status({ s }: { s: UiState }) {
  const online = s.tas.some((t) => t.connected);
  const { setStarted, setState } = useStore();
  const [leaving, setLeaving] = useState(false);
  const canGoBack = s.phase === "waiting" || s.phase === "pending";

  const goBack = async () => {
    setLeaving(true);
    try {
      await invoke("leave_session");
      setStarted(false);
      setState(null);
    } catch {}
    setLeaving(false);
  };

  return (
    <div className="space-y-3">
      <Notices
        vpn={s.vpn ?? []}
        ai={s.ai ?? []}
        vm={s.vm ?? []}
        devices={s.devices ?? []}
        reportedItems={s.reported_items ?? []}
        rejectedItems={s.rejected_items ?? []}
        onReport={async (category, item) => {
          await invoke("report_false_positive", { category, item, note: null });
        }}
      />
      {canGoBack && (
        <Button variant="outline" size="sm" className="w-full" disabled={leaving} onClick={goBack}>
          <ArrowRight className="size-4" /> {leaving ? "در حال بازگشت…" : "بازگشت و تغییر شماره دانشجویی / اتاق"}
        </Button>
      )}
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

      {!s.finished && <FilesCards s={s} />}

      <NotificationsCard s={s} />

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

/** Soft, mellow continuous ambient melody (warm lo-fi major-7th chimes) while TA has `sound` enabled. */
function useMellowSound(active: boolean) {
  useEffect(() => {
    if (!active) return;
    let ctx: AudioContext | null = null;
    let master: GainNode | null = null;
    let timer: ReturnType<typeof setInterval> | null = null;
    try {
      ctx = new AudioContext();
      master = ctx.createGain();
      master.gain.value = 0.35;
      const filter = ctx.createBiquadFilter();
      filter.type = "lowpass";
      filter.frequency.value = 1600;
      master.connect(filter).connect(ctx.destination);

      // Gentle pentatonic / Cmaj9 chord progression frequencies (Hz)
      const chords = [
        [261.63, 329.63, 392.0, 493.88], // Cmaj7
        [220.0, 261.63, 329.63, 392.0],  // Am7
        [174.61, 220.0, 261.63, 329.63], // Fmaj7
        [196.0, 246.94, 293.66, 392.0],  // G6
      ];
      let step = 0;

      const playPhrase = () => {
        if (!ctx || !master) return;
        if (ctx.state === "suspended") ctx.resume().catch(() => {});
        const now = ctx.currentTime;
        const chord = chords[step % chords.length];
        step += 1;
        chord.forEach((freq, idx) => {
          if (!ctx || !master) return;
          const osc = ctx.createOscillator();
          const g = ctx.createGain();
          osc.type = "sine";
          osc.frequency.setValueAtTime(freq, now + idx * 0.22);
          g.gain.setValueAtTime(0.0001, now + idx * 0.22);
          g.gain.linearRampToValueAtTime(0.55, now + idx * 0.22 + 0.3);
          g.gain.exponentialRampToValueAtTime(0.0001, now + idx * 0.22 + 2.6);
          osc.connect(g).connect(master);
          osc.start(now + idx * 0.22);
          osc.stop(now + idx * 0.22 + 2.7);
        });
      };

      playPhrase();
      timer = setInterval(playPhrase, 3000);
    } catch {}
    return () => {
      if (timer) clearInterval(timer);
      try {
        if (master && ctx) master.gain.setTargetAtTime(0.0001, ctx.currentTime, 0.08);
        setTimeout(() => ctx?.close().catch(() => {}), 250);
      } catch {}
    };
  }, [active]);
}

function Shell() {
  const { started, state, setState, setStarted, setLoginError } = useStore();
  const admin = useQuery({
    queryKey: ["admin-status"],
    queryFn: () => invoke<{ is_admin: boolean; os: string }>("admin_status"),
    staleTime: Infinity,
  });
  const isAdmin = admin.data?.is_admin === true;

  useMellowSound(Boolean(isAdmin && started && state && !state.finished && state.sound));
  useEffect(() => {
    if (!isAdmin) return;
    invoke<UiState | null>("get_state").then((s) => {
      if (s) {
        setStarted(true);
        setState(s);
      }
    });
    const un = listen<UiState>("student-state", (e) => {
      const s = e.payload;
      // If the TA rejected this login (e.g. HWID locked, not in roster, wrong Wi-Fi),
      // stay on / return immediately to the Login screen and show the reason there.
      if (!s.accepted && s.reject_reason) {
        const reason = s.reject_reason;
        invoke("leave_session").catch(() => {});
        setLoginError(reason);
        setStarted(false);
        setState(null);
        return;
      }
      setState(s);
    });
    return () => {
      un.then((f) => f());
    };
  }, [isAdmin]);

  return (
    <main className="mx-auto flex min-h-full max-w-2xl flex-col gap-3 p-4">
      <header className="flex items-center gap-2">
        <ShieldCheck className="size-5 text-primary" />
        <h1 className="text-base font-semibold">PLCGuard</h1>
        <span className="mr-auto text-xs text-muted-foreground">نسخه دانشجو</span>
      </header>
      {admin.isLoading ? (
        <p className="py-12 text-center text-xs text-muted-foreground">در حال بررسی سطح دسترسی…</p>
      ) : !isAdmin ? (
        <AdminGate os={admin.data?.os} />
      ) : started && state ? (
        <Status s={state} />
      ) : started ? (
        <p className="text-muted-foreground">در حال اتصال…</p>
      ) : (
        <Setup />
      )}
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
