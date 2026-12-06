import { useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { useMutation } from "@tanstack/react-query";
import { createColumnHelper, flexRender, getCoreRowModel, getSortedRowModel, useReactTable, type SortingState } from "@tanstack/react-table";
import { AlertTriangle, Bell, Copy, Download, Eraser, Monitor, Pause, Play, Square, Users, Volume2, VolumeX } from "lucide-react";
import { Badge, Button, Card, CardContent, CardHeader, CardTitle, ConfirmDialog, Input, Label, cn } from "@plcguard/ui";
import { Settings } from "./Settings";
import { Defaults } from "./Defaults";
import { Files } from "./Files";
import { StudentPage } from "./StudentPage";
import { NotifyDialog } from "./NotifyDialog";
import { useStore, type Alert, type Snapshot, type StudentRow } from "./store";

const STATUS: Record<string, { label: string; tone: "ok" | "warn" | "danger" | "info" | "neutral"; rank: number }> = {
  violation: { label: "تخلف", tone: "danger", rank: 0 },
  nofw: { label: "فایروال خاموش", tone: "danger", rank: 0 },
  suspect: { label: "مشکوک (قطع)", tone: "danger", rank: 1 },
  offline: { label: "حالت آفلاین", tone: "info", rank: 5 },
  closed: { label: "برنامه بسته شد", tone: "danger", rank: 2 },
  absent: { label: "غایب", tone: "danger", rank: 3 },
  silent: { label: "سکوت", tone: "warn", rank: 4 },
  left: { label: "خارج شد", tone: "warn", rank: 5 },
  paused: { label: "توقف موقت", tone: "info", rank: 6 },
  waiting: { label: "منتظر ورود", tone: "neutral", rank: 6 },
  online: { label: "آنلاین", tone: "ok", rank: 7 },
  finished: { label: "پایان", tone: "info", rank: 8 },
};

const phaseLabel = { pending: "قبل از شروع", running: "در حال برگزاری", paused: "توقف موقت", ended: "پایان یافته", "": "" } as const;
const lines = (s: string) => s.split(/[\n,]+/).map((x) => x.trim()).filter(Boolean);
const time = (ms: number) => new Date(ms).toLocaleTimeString("fa-IR", { hour12: false });

function ago(now: number, ts: number) {
  if (!ts) return "—";
  const s = Math.max(0, Math.round((now - ts) / 1000));
  return s < 60 ? `${s}ث` : `${Math.floor(s / 60)}د ${s % 60}ث`;
}

function beep() {
  try {
    const c = new AudioContext();
    const o = c.createOscillator();
    const g = c.createGain();
    o.frequency.value = 880;
    g.gain.value = 0.15;
    o.connect(g).connect(c.destination);
    o.start();
    o.stop(c.currentTime + 0.25);
  } catch {}
}

function useAlertSound(alerts: Alert[]) {
  const last = useRef<number | null>(null);
  useEffect(() => {
    const top = alerts[0]?.id ?? 0;
    if (last.current !== null && top > last.current && alerts.some((a) => a.id > (last.current ?? 0) && a.level === "danger")) beep();
    last.current = top;
  }, [alerts]);
}

// ---------------------------------------------------------------- header

function Header({ s }: { s: Snapshot }) {
  const start = useMutation({ mutationFn: () => invoke("start_exam") });
  const pause = useMutation({ mutationFn: () => invoke("pause_exam") });
  const resume = useMutation({ mutationFn: () => invoke("resume_exam") });
  const end = useMutation({ mutationFn: () => invoke("end_exam") });
  const clearAll = useMutation({ mutationFn: () => invoke("clear_overlay", { student: null }) });
  const [notifyModal, setNotifyModal] = useState(false);
  const [confirmAct, setConfirmAct] = useState<"start" | "pause" | "resume" | "end" | null>(null);
  const notifyAll = useMutation({
    mutationFn: (v: { text?: string; image?: string | null }) =>
      invoke("signal_student", { student: "*", notify: v.text ?? null, image: v.image ?? null, blueBorder: null, sound: null }),
  });
  const [copiedAddr, setCopiedAddr] = useState<string | null>(null);
  const online = s.students.filter((x) => x.status === "online").length;
  const bad = s.students.filter((x) => ["violation", "suspect", "closed", "absent"].includes(x.status)).length;
  const copyAddr = (a: string) => {
    navigator.clipboard?.writeText(a);
    setCopiedAddr(a);
    setTimeout(() => setCopiedAddr((cur) => (cur === a ? null : cur)), 1500);
  };

  return (
    <header className="space-y-2 border-b bg-card px-4 py-2.5">
      <div className="flex flex-wrap items-center gap-3">
        <div>
          <div className="text-sm font-semibold">{s.exam_name || "آزمون"}</div>
          <div className="text-xs text-muted-foreground">
            {s.is_central ? "TA مرکزی" : "TA"} · {s.ta_name} · <span className="num">:{s.listen_port}</span>
          </div>
        </div>
        <Badge tone={s.phase === "running" ? "ok" : s.phase === "paused" ? "warn" : s.phase === "ended" ? "neutral" : "info"}>{phaseLabel[s.phase]}</Badge>
        <button
          className="num flex items-center gap-1.5 rounded-md border bg-muted px-2.5 py-1 text-sm font-semibold tracking-widest"
          title="کپی کد اتاق"
          onClick={() => navigator.clipboard?.writeText(s.room_code)}
        >
          {s.room_code} <Copy className="size-3.5 opacity-60" />
        </button>
        <div className="flex items-center gap-3 text-xs">
          <span className="flex items-center gap-1"><Users className="size-3.5" /><span className="num">{online}/{s.roster_count}</span> آنلاین</span>
          <span className={cn("flex items-center gap-1", bad && "font-semibold text-danger")}><AlertTriangle className="size-3.5" /><span className="num">{bad}</span> مشکل</span>
          <span className="text-muted-foreground">TAهای متصل: <span className="num">{s.peers.length + 1}</span></span>
          {s.required_ssid && (
            <span className="text-muted-foreground" title="وای‌فای الزامی TA مرکزی">
              Wi-Fi: <span className="num" dir="ltr">{s.required_ssid}</span>
            </span>
          )}
        </div>
        <div className="mr-auto flex flex-wrap gap-2">
          <Button variant="outline" size="sm" onClick={() => setNotifyModal(true)}>
            <Bell className="size-3.5" /> نوتیف به همه
          </Button>
          <Button variant="outline" size="sm" onClick={() => clearAll.mutate()}>
            <Eraser className="size-3.5" /> بستن همه قرمزها
          </Button>
          {s.is_central && s.phase === "pending" && (
            <Button size="sm" disabled={s.roster_count === 0} onClick={() => setConfirmAct("start")}>
              <Play className="size-3.5" /> شروع آزمون
            </Button>
          )}
          {s.is_central && s.phase === "running" && (
            <Button variant="outline" size="sm" onClick={() => setConfirmAct("pause")}>
              <Pause className="size-3.5" /> توقف موقت
            </Button>
          )}
          {s.is_central && s.phase === "paused" && (
            <Button size="sm" onClick={() => setConfirmAct("resume")}>
              <Play className="size-3.5" /> از سرگیری آزمون
            </Button>
          )}
          {s.is_central && (s.phase === "running" || s.phase === "paused") && (
            <Button variant="danger" size="sm" onClick={() => setConfirmAct("end")}>
              <Square className="size-3.5" /> پایان آزمون
            </Button>
          )}
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-1.5 border-t pt-2 text-xs">
        <span className="text-muted-foreground">آدرس دستی TA:</span>
        {s.local_addrs && s.local_addrs.length > 0 ? (
          s.local_addrs.map((addr) => (
            <button
              key={addr}
              className="num inline-flex items-center gap-1 rounded border bg-muted/70 px-2 py-0.5 text-xs hover:bg-muted"
              title="کلیک برای کپی آدرس دستی"
              onClick={() => copyAddr(addr)}
            >
              {addr}
              {copiedAddr === addr ? <span className="text-ok">✓</span> : <Copy className="size-3 opacity-60" />}
            </button>
          ))
        ) : (
          <span className="num text-muted-foreground">:{s.listen_port}</span>
        )}
      </div>
      <NotifyDialog
        open={notifyModal}
        onOpenChange={setNotifyModal}
        title="ارسال نوتیفیکیشن همگانی به همه دانشجوها"
        busy={notifyAll.isPending}
        onSend={(v) => notifyAll.mutate(v)}
      />
      <ConfirmDialog
        open={confirmAct !== null}
        onOpenChange={(o) => !o && setConfirmAct(null)}
        title={
          confirmAct === "start"
            ? "شروع آزمون"
            : confirmAct === "pause"
              ? "توقف موقت آزمون"
              : confirmAct === "resume"
                ? "از سرگیری آزمون"
                : "پایان آزمون"
        }
        description={
          confirmAct === "start"
            ? "آزمون برای همه‌ی دانشجوها شروع شود؟"
            : confirmAct === "pause"
              ? "فایروال دانشجوها موقتاً غیرفعال می‌شود و بدون تخلف یا غیبت می‌توانند برنامه را ببندند."
              : confirmAct === "resume"
                ? "آزمون دوباره از سر گرفته شود؟"
                : "آزمون برای همه‌ی دانشجوها پایان یابد؟"
        }
        confirmText={confirmAct === "end" ? "پایان آزمون" : "تأیید"}
        variant={confirmAct === "end" ? "danger" : "default"}
        onConfirm={() => {
          if (confirmAct === "start") start.mutate();
          else if (confirmAct === "pause") pause.mutate();
          else if (confirmAct === "resume") resume.mutate();
          else if (confirmAct === "end") end.mutate();
        }}
      />
    </header>
  );
}

// -------------------------------------------------------------- students

const ch = createColumnHelper<StudentRow>();

/** Statuses that make a row red and bring it to the top. */
const RED = ["violation", "nofw", "suspect", "closed"];

const GROUPS: { key: string; label: string; test: (r: StudentRow) => boolean }[] = [
  { key: "all", label: "همه", test: () => true },
  { key: "waiting", label: "منتظر ورود", test: (r) => r.status === "waiting" },
  { key: "healthy", label: "آنلاین (سالم)", test: (r) => r.status === "online" || r.status === "silent" },
  { key: "bad", label: "متخلف", test: (r) => r.status === "violation" || r.status === "nofw" },
  { key: "left", label: "خارج شده", test: (r) => ["suspect", "closed", "left", "absent"].includes(r.status) },
  { key: "offline", label: "بررسی آفلاین", test: (r) => r.status === "offline" || r.offline || r.offline_requested },
];

function Students({ s, onOpen }: { s: Snapshot; onOpen: (id: string) => void }) {
  const [q, setQ] = useState("");
  const [filter, setFilter] = useState("all");
  const [sorting, setSorting] = useState<SortingState>([{ id: "status", desc: false }]);
  const [notifyTarget, setNotifyTarget] = useState<{ id: string; name: string } | null>(null);
  const clear = useMutation({ mutationFn: (id: string) => invoke("clear_overlay", { student: id }) });
  const signal = useMutation({
    mutationFn: (v: { id: string; notify?: string; image?: string | null; blueBorder?: boolean; sound?: boolean }) =>
      invoke("signal_student", {
        student: v.id,
        notify: v.notify ?? null,
        image: v.image ?? null,
        blueBorder: v.blueBorder ?? null,
        sound: v.sound ?? null,
      }),
  });

  const group = GROUPS.find((g) => g.key === filter) ?? GROUPS[0];
  const data = useMemo(
    () => s.students.filter((x) => group.test(x) && (!q || x.id.includes(q) || x.name.includes(q))),
    [s.students, q, filter],
  );
  const columns = useMemo(
    () => [
      ch.accessor("id", { header: "شماره", cell: (c) => <span className="num">{c.getValue()}</span> }),
      ch.accessor("name", { header: "نام", cell: (c) => c.getValue() || <span className="text-muted-foreground">—</span> }),
      ch.accessor((r) => STATUS[r.status]?.rank ?? 99, {
        id: "status",
        header: "وضعیت",
        cell: (c) => {
          const r = c.row.original;
          const st = STATUS[r.status] ?? STATUS.waiting;
          return (
            <span className="flex flex-wrap items-center gap-1">
              <Badge tone={st.tone}>{st.label}</Badge>
              {r.last_seen_ms > 0 && r.firewall === "on" && <Badge tone="ok">فایروال</Badge>}
              {r.firewall === "off" && r.status !== "nofw" && <Badge tone="danger">فایروال خاموش</Badge>}
              {r.selftest === "failed" && <Badge tone="danger">تست فایروال ناموفق</Badge>}
              {r.offline_requested && !r.offline && <Badge tone="warn">درخواست آفلاین</Badge>}
              {r.duplicate && <Badge tone="danger">دو دستگاه</Badge>}
              {r.restarts > 0 && <Badge tone="warn">ری‌استارت ×{r.restarts}</Badge>}
            </span>
          );
        },
      }),
      ch.accessor("present_pct", {
        header: "حضور",
        cell: (c) => {
          const v = c.getValue();
          return s.phase === "pending" || !s.start_ms ? <span className="text-muted-foreground">—</span> : <span className={cn("num font-semibold", v >= 95 ? "text-ok" : v >= 80 ? "text-warn" : "text-danger")}>{v}٪</span>;
        },
      }),
      ch.accessor("last_seen_ms", { header: "آخرین پیام", cell: (c) => <span className="tabular-nums text-muted-foreground" dir="rtl">{ago(s.now_ms, c.getValue())}</span> }),
      ch.accessor("violations", { header: "تخلف", cell: (c) => <span className={cn("num", c.getValue() > 0 && "font-semibold text-danger")}>{c.getValue()}</span> }),
      ch.display({
        id: "gaps",
        header: "قطعی (طولانی / کوتاه)",
        cell: (c) => (
          <span className="num">
            <span className={c.row.original.gaps_long ? "font-semibold text-warn" : ""}>{c.row.original.gaps_long}</span>
            <span className="text-muted-foreground"> / {c.row.original.gaps_short}</span>
          </span>
        ),
      }),
      ch.accessor("last_violation", { header: "آخرین مورد", cell: (c) => <span className="num block max-w-56 truncate text-xs text-muted-foreground" title={c.getValue()}>{c.getValue() || "—"}</span> }),
      ch.display({
        id: "act",
        header: "",
        cell: (c) => {
          const r = c.row.original;
          return (
            <div className="flex items-center gap-1" onClick={(e) => e.stopPropagation()}>
              <Button
                size="sm"
                variant="outline"
                title="ارسال نوتیفیکیشن"
                onClick={() => setNotifyTarget({ id: r.id, name: r.name })}
              >
                <Bell className="size-3.5" />
              </Button>
              <Button
                size="sm"
                variant={r.blue_border ? "default" : "outline"}
                title={r.blue_border ? "بستن حاشیه آبی" : "آبی کردن کنار صفحه"}
                onClick={() => signal.mutate({ id: r.id, blueBorder: !r.blue_border })}
              >
                <Monitor className="size-3.5" />
              </Button>
              <Button
                size="sm"
                variant={r.sound ? "default" : "outline"}
                title={r.sound ? "قطع آهنگ ملایم" : "پخش آهنگ ملایم"}
                onClick={() => signal.mutate({ id: r.id, sound: !r.sound })}
              >
                {r.sound ? <VolumeX className="size-3.5" /> : <Volume2 className="size-3.5" />}
              </Button>
              {(r.status === "violation" || r.status === "nofw") && (
                <Button size="sm" variant="outline" onClick={() => clear.mutate(r.id)}>بستن قرمز</Button>
              )}
            </div>
          );
        },
      }),
    ],
    [s.now_ms],
  );
  const table = useReactTable({ data, columns, state: { sorting }, onSortingChange: setSorting, getCoreRowModel: getCoreRowModel(), getSortedRowModel: getSortedRowModel() });

  const groupCount = (g: (typeof GROUPS)[number]) => s.students.filter(g.test).length;

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-1.5">
        <Input className="w-48" placeholder="جستجوی شماره یا نام" value={q} onChange={(e) => setQ(e.target.value)} />
        {GROUPS.map((g) => (
          <Button key={g.key} size="sm" variant={filter === g.key ? "default" : "outline"} onClick={() => setFilter(g.key)}>
            {g.label} <span className="num">{groupCount(g)}</span>
          </Button>
        ))}
      </div>
      <Card className="overflow-hidden">
        <div className="max-h-[calc(100vh-210px)] overflow-auto">
          <table className="w-full text-right text-[13px]">
            <thead className="sticky top-0 bg-muted text-xs text-muted-foreground">
              {table.getHeaderGroups().map((hg) => (
                <tr key={hg.id}>
                  {hg.headers.map((h) => (
                    <th key={h.id} className="cursor-pointer select-none px-3 py-2 font-medium" onClick={h.column.getToggleSortingHandler()}>
                      {flexRender(h.column.columnDef.header, h.getContext())}
                    </th>
                  ))}
                </tr>
              ))}
            </thead>
            <tbody>
              {table.getRowModel().rows.map((r) => (
                <tr key={r.id} onClick={() => onOpen(r.original.id)} className={cn("cursor-pointer border-t hover:bg-muted/50", RED.includes(r.original.status) && "border-s-4 border-s-danger bg-danger/15 hover:bg-danger/20")}>
                  {r.getVisibleCells().map((c) => (
                    <td key={c.id} className="px-3 py-1.5">{flexRender(c.column.columnDef.cell, c.getContext())}</td>
                  ))}
                </tr>
              ))}
              {data.length === 0 && (
                <tr><td colSpan={9} className="p-6 text-center text-muted-foreground">دانشجویی یافت نشد</td></tr>
              )}
            </tbody>
          </table>
        </div>
      </Card>
      <NotifyDialog
        open={notifyTarget !== null}
        onOpenChange={(o) => !o && setNotifyTarget(null)}
        title={notifyTarget ? `ارسال نوتیفیکیشن به ${notifyTarget.name || notifyTarget.id} (${notifyTarget.id})` : "ارسال نوتیفیکیشن"}
        busy={signal.isPending}
        onSend={(v) => notifyTarget && signal.mutate({ id: notifyTarget.id, notify: v.text, image: v.image })}
      />
    </div>
  );
}

// ---------------------------------------------------------------- alerts

function Alerts({ s, onOpen }: { s: Snapshot; onOpen: (id: string) => void }) {
  const clear = useMutation({ mutationFn: (id: string) => invoke("clear_overlay", { student: id }) });
  const signal = useMutation({
    mutationFn: (v: { id: string; notify?: string; blueBorder?: boolean; sound?: boolean }) =>
      invoke("signal_student", { student: v.id, notify: v.notify ?? null, blueBorder: v.blueBorder ?? null, sound: v.sound ?? null }),
  });
  const grant = useMutation({ mutationFn: (id: string) => invoke("grant_offline", { student: id, allow: true }) });
  return (
    <Card>
      <CardHeader>
        <CardTitle>هشدارهای زنده</CardTitle>
        <span className="num text-xs text-muted-foreground">{s.alerts.length}</span>
      </CardHeader>
      <div className="max-h-[calc(100vh-190px)] divide-y overflow-auto">
        {s.alerts.length === 0 && <p className="p-6 text-center text-muted-foreground">هنوز هشداری نیست</p>}
        {s.alerts.map((a) => (
          <div
            key={a.id}
            className={cn("flex items-center gap-2 px-3 py-1.5", a.student_id && "cursor-pointer hover:bg-muted/50")}
            onClick={() => a.student_id && onOpen(a.student_id)}
          >
            <span className={cn("size-2 shrink-0 rounded-full", a.level === "danger" ? "bg-danger" : a.level === "warn" ? "bg-warn" : "bg-primary")} />
            <span className="num w-16 shrink-0 text-xs text-muted-foreground">{time(a.ts_ms)}</span>
            <span className="num w-24 shrink-0">{a.student_id}</span>
            <span className="min-w-0 flex-1 truncate" title={a.text}>{a.text}</span>
            {a.kind === "offline_request" && (
              <Button size="sm" onClick={(e) => { e.stopPropagation(); grant.mutate(a.student_id); }}>تأیید آفلاین</Button>
            )}
            {(a.kind === "violation" || a.kind === "overlay") && (
              <Button size="sm" variant="outline" onClick={(e) => { e.stopPropagation(); clear.mutate(a.student_id); }}>بستن قرمز</Button>
            )}
          </div>
        ))}
      </div>
    </Card>
  );
}

// ------------------------------------------------------------------ shell

export function Dashboard() {
  const s = useStore((x) => x.snap)!;
  const [tab, setTab] = useState<"students" | "alerts" | "files" | "settings" | "defaults">("students");
  const [open, setOpen] = useState<string | null>(null);
  useAlertSound(s.alerts);
  const tabs = [
    ["students", "دانشجوها"],
    ["alerts", `هشدارها (${s.alerts.length})`],
    ["files", `فایل‌ها (${s.shared_files.length}/${s.uploaded_files.length})`],
    ["settings", "تنظیمات"],
    ["defaults", "پیش‌فرض‌ها"],
  ] as const;
  return (
    <div className="flex h-full flex-col">
      <Header s={s} />
      {s.pending.length > 0 && (
        <div className="border-b-2 border-warn bg-warn/15 px-3 py-2">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="font-bold text-warn">درخواست عضویت TA جدید:</span>
            {s.pending.map((p) => (
              <div key={p.ta_id} className="flex items-center gap-2 rounded-md border border-warn/40 bg-card px-2.5 py-1">
                <span className="font-semibold">{p.name}</span>
                <span className="num text-[11px] text-muted-foreground">{p.ta_id}</span>
                <Button size="sm" className="h-6 px-2.5 text-xs" onClick={() => invoke("decide_join", { taId: p.ta_id, approve: true })}>
                  تأیید
                </Button>
                <Button size="sm" variant="outline" className="h-6 px-2.5 text-xs" onClick={() => invoke("decide_join", { taId: p.ta_id, approve: false })}>
                  رد
                </Button>
              </div>
            ))}
          </div>
        </div>
      )}
      {(s.fp_reports?.length ?? 0) > 0 && (
        <div className="border-b-2 border-primary/60 bg-primary/10 px-3 py-2">
          <div className="space-y-1.5 text-xs">
            <div className="font-bold text-primary">گزارش اشتباه برنامه از دانشجو ({s.fp_reports.length}):</div>
            {s.fp_reports.map((fp) => (
              <div key={fp.id} className="flex flex-wrap items-center gap-2 rounded-md border border-primary/30 bg-card px-2.5 py-1.5">
                <span className="font-semibold">{fp.student_name || fp.student_id}</span>
                <span className="num text-[11px] text-muted-foreground">({fp.student_id})</span>
                <Badge tone="warn">{fp.category}</Badge>
                <span className="min-w-0 flex-1 truncate text-foreground" title={fp.item}>{fp.item}</span>
                <Button
                  size="sm"
                  className="h-6 px-2.5 text-xs"
                  onClick={() => invoke("set_exemption", { student: fp.student_id, category: fp.category, item: fp.item, allow: true })}
                >
                  پذیرش (معافیت همین مورد)
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  className="h-6 px-2.5 text-xs"
                  onClick={() => invoke("dismiss_fp_report", { student: fp.student_id, category: fp.category, item: fp.item })}
                >
                  رد
                </Button>
              </div>
            ))}
          </div>
        </div>
      )}
      {!open && (
        <nav className="flex gap-1 border-b bg-card px-3">
          {tabs.map(([k, label]) => (
            <button key={k} onClick={() => setTab(k)} className={cn("border-b-2 px-3 py-2 text-[13px]", tab === k ? "border-primary font-semibold" : "border-transparent text-muted-foreground")}>
              {label}
              {k === "settings" && s.pending.length > 0 && <span className="mr-1 inline-block size-2 rounded-full bg-warn" />}
            </button>
          ))}
        </nav>
      )}
      <main className="flex-1 overflow-auto p-3">
        {open ? (
          <StudentPage id={open} onBack={() => setOpen(null)} />
        ) : (
          <>
            {tab === "students" && <Students s={s} onOpen={setOpen} />}
            {tab === "alerts" && <Alerts s={s} onOpen={setOpen} />}
            {tab === "files" && <Files s={s} />}
            {tab === "settings" && <Settings s={s} />}
            {tab === "defaults" && <Defaults />}
          </>
        )}
      </main>
    </div>
  );
}
