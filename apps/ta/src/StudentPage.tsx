import { useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { useMutation, useQuery } from "@tanstack/react-query";
import { ArrowRight, Bell, Download, ExternalLink, Eye, FolderOpen, ImagePlus, Monitor, Pencil, Upload, Volume2, VolumeX, X } from "lucide-react";
import { Badge, Button, Card, CardContent, CardHeader, CardTitle, Markdown, Textarea, cn } from "@plcguard/ui";
import { useStore, type EventView, type StudentDetail } from "./store";
import { compressImageFile } from "./imageUtil";

const KIND: Record<string, { label: string; tone: "danger" | "warn" | "neutral" | "info" }> = {
  violation: { label: "تخلف", tone: "danger" },
  overlay: { label: "پنجره قرمز", tone: "danger" },
  app_closing: { label: "بستن برنامه", tone: "danger" },
  firewall: { label: "فایروال", tone: "warn" },
  gap_long: { label: "قطعی طولانی", tone: "warn" },
  gap_short: { label: "قطعی کوتاه", tone: "neutral" },
  hello: { label: "ورود", tone: "info" },
  final_log: { label: "گزارش نهایی", tone: "info" },
  offline_request: { label: "درخواست آفلاین", tone: "warn" },
  offline_log: { label: "لاگ آفلاین", tone: "info" },
  netchange: { label: "تغییر شبکه", tone: "warn" },
  ta_notify: { label: "پیام TA", tone: "info" },
};

const clock = (ms: number) => new Date(ms).toLocaleTimeString("fa-IR", { hour12: false });
const dur = (ms: number) => {
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s}ث`;
  const m = Math.floor(s / 60);
  return m < 60 ? `${m}د ${s % 60}ث` : `${Math.floor(m / 60)}س ${m % 60}د`;
};

/** Present (green) / absent (red) bar over the whole exam, with a mark for every violation. */
function Timeline({ d }: { d: StudentDetail }) {
  const W = 1000;
  const span = Math.max(1, d.to_ms - d.from_ms);
  const x = (t: number) => Math.min(W, Math.max(0, ((t - d.from_ms) / span) * W));
  // every notable moment gets a marker: entries (blue), firewall on (green), bad things (red)
  const tone = (e: EventView) =>
    e.kind === "hello" ? "info" : e.kind === "netchange" ? "warn" : e.kind === "firewall" && e.ok ? "ok" : e.kind === "selftest" && e.ok ? "ok" : e.kind === "final_log" ? "muted" : "bad";
  const marks = d.events.filter((e) => ["violation", "overlay", "app_closing", "firewall", "hello", "final_log", "offline_request", "netchange"].includes(e.kind));
  const fillOf = (t: string) => (t === "info" ? "fill-primary" : t === "warn" ? "fill-warn" : t === "ok" ? "fill-ok" : t === "muted" ? "fill-muted-foreground" : "fill-danger");
  const strokeOf = (t: string) => (t === "info" ? "stroke-primary" : t === "warn" ? "stroke-warn" : t === "ok" ? "stroke-ok" : t === "muted" ? "stroke-muted-foreground" : "stroke-danger");
  return (
    <div>
      <svg viewBox={`0 0 ${W} 74`} className="w-full" role="img" aria-label="حضور و غیبت" direction="ltr">
        <rect x="0" y="22" width={W} height="30" rx="4" className="fill-danger/35" />
        {(d.paused ?? []).map(([s, e], i) => (
          <rect key={`p-${i}`} x={x(s)} y="22" width={Math.max(2, x(e) - x(s))} height="30" className="fill-sky-400/65">
            <title>{`توقف موقت: ${clock(s)} تا ${clock(e)} (${dur(e - s)})`}</title>
          </rect>
        ))}
        {d.present.map(([s, e], i) => (
          <rect key={i} x={x(s)} y="22" width={Math.max(2, x(e) - x(s))} height="30" className="fill-ok">
            <title>{`حاضر: ${clock(s)} تا ${clock(e)} (${dur(e - s)})`}</title>
          </rect>
        ))}
        {marks.map((m, i) => (
          <g key={i}>
            <line x1={x(m.ts_ms)} x2={x(m.ts_ms)} y1="14" y2="60" className={strokeOf(tone(m))} strokeWidth="2" />
            <polygon points={`${x(m.ts_ms) - 6},4 ${x(m.ts_ms) + 6},4 ${x(m.ts_ms)},16`} className={fillOf(tone(m))}>
              <title>{`${clock(m.ts_ms)} — ${KIND[m.kind]?.label ?? m.kind}${m.detail ? `: ${m.detail}` : ""}`}</title>
            </polygon>
          </g>
        ))}
        {[0, 0.25, 0.5, 0.75, 1].map((f) => (
          <text key={f} x={f * W} y="72" fontSize="16" textAnchor={f === 0 ? "start" : f === 1 ? "end" : "middle"} className="num fill-muted-foreground">
            {clock(d.from_ms + span * f)}
          </text>
        ))}
      </svg>
      <div className="mt-1 flex flex-wrap gap-3 text-[11px] text-muted-foreground">
        <span className="flex items-center gap-1"><i className="inline-block size-2.5 rounded-sm bg-ok" /> حاضر</span>
        <span className="flex items-center gap-1"><i className="inline-block size-2.5 rounded-sm bg-sky-400/75" /> توقف موقت</span>
        <span className="flex items-center gap-1"><i className="inline-block size-2.5 rounded-sm bg-danger/40" /> غایب (قطع، برنامه بسته، یا فایروال خاموش)</span>
        <span className="flex items-center gap-1"><i className="inline-block size-0 border-x-[5px] border-t-[8px] border-x-transparent border-t-danger" /> تخلف / بستن برنامه / فایروال خاموش</span>
        <span className="flex items-center gap-1"><i className="inline-block size-0 border-x-[5px] border-t-[8px] border-x-transparent border-t-primary" /> ورود</span>
        <span className="flex items-center gap-1"><i className="inline-block size-0 border-x-[5px] border-t-[8px] border-x-transparent border-t-ok" /> فایروال روشن شد</span>
      </div>
    </div>
  );
}

/** Stretches (start, end) of the exam during which the student was not there (excluding paused intervals). */
function absences(d: StudentDetail): [number, number][] {
  const covered: [number, number][] = [...d.present, ...(d.paused ?? [])].sort((a, b) => a[0] - b[0]);
  const merged: [number, number][] = [];
  for (const [s, e] of covered) {
    if (merged.length && s <= merged[merged.length - 1][1] + 1_000) {
      merged[merged.length - 1][1] = Math.max(merged[merged.length - 1][1], e);
    } else {
      merged.push([s, e]);
    }
  }
  const out: [number, number][] = [];
  let cur = d.from_ms;
  for (const [s, e] of merged) {
    if (s - cur > 1_000) out.push([cur, s]); // gaps within the tolerance are already merged away
    cur = Math.max(cur, e);
  }
  if (d.to_ms - cur > 1_000) out.push([cur, d.to_ms]);
  return out;
}

export function StudentPage({ id, onBack }: { id: string; onBack: () => void }) {
  const [msg, setMsg] = useState<string | null>(null);
  const [savedPath, setSavedPath] = useState<string | null>(null);
  const [notifyText, setNotifyText] = useState("");
  const [notifyImg, setNotifyImg] = useState<string | null>(null);
  const [notifyPreview, setNotifyPreview] = useState(false);
  const imgInputRef = useRef<HTMLInputElement>(null);
  const q = useQuery({ queryKey: ["detail", id], queryFn: () => invoke<StudentDetail>("student_detail", { student: id }), refetchInterval: 4000 });
  const clear = useMutation({ mutationFn: () => invoke("clear_overlay", { student: id }) });
  const signal = useMutation({
    mutationFn: (v: { notify?: string; image?: string | null; blueBorder?: boolean; sound?: boolean }) =>
      invoke("signal_student", {
        student: id,
        notify: v.notify ?? null,
        image: v.image ?? null,
        blueBorder: v.blueBorder ?? null,
        sound: v.sound ?? null,
      }),
    onSuccess: (_, v) => {
      if (v.notify || v.image) {
        setNotifyText("");
        setNotifyImg(null);
        setMsg("نوتیفیکیشن برای دانشجو ارسال شد");
      } else if (v.blueBorder !== undefined) {
        setMsg(v.blueBorder ? "حاشیه‌ی آبی روی صفحه‌ی دانشجو فعال شد" : "حاشیه‌ی آبی بسته شد");
      } else if (v.sound !== undefined) {
        setMsg(v.sound ? "آهنگ ملایم روی لپ‌تاپ دانشجو پخش شد" : "پخش آهنگ قطع شد");
      }
      q.refetch();
    },
    onError: (e) => setMsg(String(e)),
  });
  const grant = useMutation({
    mutationFn: (allow: boolean) => invoke("grant_offline", { student: id, allow }),
    onSuccess: (_, allow) => setMsg(allow ? "حالت آفلاین تأیید شد" : "حالت آفلاین لغو شد"),
    onError: (e) => setMsg(String(e)),
  });
  const saveLog = useMutation({
    mutationFn: () => invoke<string>("save_offline_log", { student: id }),
    onSuccess: (p) => {
      setSavedPath(p);
      setMsg(`لاگ رمزگشایی و ذخیره شد: ${p}`);
    },
    onError: (e) => {
      setSavedPath(null);
      setMsg(String(e));
    },
  });
  const exportOneFile = useMutation({
    mutationFn: (fileId: string) => invoke<string>("export_upload", { fileId }),
    onSuccess: (p) => {
      setSavedPath(p);
      setMsg(`رمزگشایی و ذخیره شد: ${p}`);
    },
    onError: (e) => {
      setSavedPath(null);
      setMsg(String(e));
    },
  });
  const exportAllFiles = useMutation({
    mutationFn: () => invoke<[number, string]>("export_student_uploads_zip", { studentId: id }),
    onSuccess: ([n, p]) => {
      setSavedPath(p);
      setMsg(`${n} فایل این دانشجو در زیپ ذخیره شد: ${p}`);
    },
    onError: (e) => {
      setSavedPath(null);
      setMsg(String(e));
    },
  });
  const exportReport = useMutation({
    mutationFn: () => invoke<string>("export_student_report_zip", { studentId: id }),
    onSuccess: (p) => {
      setSavedPath(p);
      setMsg(`گزارش این دانشجو ذخیره شد: ${p}`);
    },
    onError: (e) => {
      setSavedPath(null);
      setMsg(String(e));
    },
  });
  const exportStudentAll = useMutation({
    mutationFn: () => invoke<string>("export_student_all_zip", { studentId: id }),
    onSuccess: (p) => {
      setSavedPath(p);
      setMsg(`گزارش و فایل‌های این دانشجو ذخیره شد: ${p}`);
    },
    onError: (e) => {
      setSavedPath(null);
      setMsg(String(e));
    },
  });
  const allUploads = useStore((st) => st.snap?.uploaded_files);
  const allFpReports = useStore((st) => st.snap?.fp_reports);
  const allExemptions = useStore((st) => st.snap?.exemptions);
  const studentFiles = useMemo(() => (allUploads ?? []).filter((u) => u.student_id === id), [allUploads, id]);
  const studentFpReports = useMemo(() => (allFpReports ?? []).filter((r) => r.student_id === id), [allFpReports, id]);
  const studentExemptions = useMemo(() => (allExemptions ?? []).filter((e) => e.student_id === id), [allExemptions, id]);
  const fmtSize = (n: number) => (n < 1024 ? `${n} B` : n < 1024 * 1024 ? `${(n / 1024).toFixed(1)} KB` : `${(n / (1024 * 1024)).toFixed(2)} MB`);

  const d = q.data;
  const gone = d ? absences(d) : [];
  const away = gone.reduce((a, [s, e]) => a + (e - s), 0);
  const longest = gone.reduce((a, [s, e]) => Math.max(a, e - s), 0);
  const bad = d?.events.filter((e) => e.kind === "violation").length ?? 0;

  const row = (e: EventView, i: number) => {
    const k = KIND[e.kind] ?? { label: e.kind, tone: "neutral" as const };
    return (
      <div key={i} className="flex items-start gap-2 px-3 py-1.5">
        <span className="num w-16 shrink-0 pt-0.5 text-xs text-muted-foreground">{clock(e.ts_ms)}</span>
        <Badge tone={k.tone}>{k.label}</Badge>
        <div className="tabular-nums min-w-0 flex-1 truncate text-xs" dir="auto" title={e.detail}>
          {e.detail || (e.ms ? dur(e.ms) : "")}
        </div>
      </div>
    );
  };

  return (
    <div className="mx-auto max-w-6xl space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <Button variant="outline" size="sm" onClick={onBack}>
          <ArrowRight className="size-3.5" /> بازگشت
        </Button>
        <div>
          <div className="text-base font-semibold">{d?.name || "دانشجو"}</div>
          <div className="num text-xs text-muted-foreground">{id}</div>
        </div>
        {d && <Badge tone={d.firewall === "on" ? "ok" : d.firewall === "off" ? "danger" : "neutral"}>فایروال: {d.firewall === "on" ? "فعال" : d.firewall === "off" ? "خاموش" : "نامشخص"}</Badge>}
        {d && d.selftest !== "unknown" && <Badge tone={d.selftest === "ok" ? "ok" : "danger"}>تست فایروال: {d.selftest === "ok" ? "موفق" : "ناموفق"}</Badge>}
        <div className="mr-auto flex flex-wrap gap-1.5">
          <Button size="sm" variant="outline" disabled={exportReport.isPending} onClick={() => exportReport.mutate()}>
            <Download className="size-3.5" /> دانلود گزارش
          </Button>
          <Button size="sm" disabled={exportStudentAll.isPending} onClick={() => exportStudentAll.mutate()}>
            <Download className="size-3.5" /> دانلود همه (گزارش + فایل)
          </Button>
          <Button size="sm" variant="outline" onClick={() => clear.mutate()}>بستن قرمز</Button>
        </div>
      </div>

      {!d && <p className="text-muted-foreground">در حال بارگذاری…</p>}
      {msg && (
        <div className="space-y-2 rounded-md border border-ok/40 bg-ok/10 p-2.5 text-xs">
          <div className="select-all break-all" dir="auto">{msg}</div>
          {savedPath && (
            <div className="flex flex-wrap gap-1.5">
              <Button size="sm" variant="outline" onClick={() => invoke("open_file", { path: savedPath }).catch(() => {})}>
                <ExternalLink className="size-3.5" /> باز کردن فایل
              </Button>
              <Button size="sm" variant="outline" onClick={() => invoke("open_folder", { path: savedPath }).catch(() => {})}>
                <FolderOpen className="size-3.5" /> باز کردن پوشه
              </Button>
            </div>
          )}
        </div>
      )}

      {d && (
        <>
          {(studentFpReports.length > 0 || studentExemptions.length > 0) && (
            <Card className="border-primary/40">
              <CardHeader>
                <CardTitle>گزارش‌های اشتباه و معافیت‌های این دانشجو (فقط این آزمون)</CardTitle>
              </CardHeader>
              <CardContent className="space-y-2 text-xs">
                {studentFpReports.map((fp) => (
                  <div key={fp.id} className="flex flex-wrap items-center gap-2 rounded border border-warn/40 bg-warn/10 px-2.5 py-1.5">
                    <Badge tone="warn">گزارش در انتظار: {fp.category}</Badge>
                    <span className="min-w-0 flex-1 break-all">{fp.item}</span>
                    <Button size="sm" onClick={() => invoke("set_exemption", { student: id, category: fp.category, item: fp.item, allow: true })}>
                      پذیرش (معافیت)
                    </Button>
                    <Button size="sm" variant="outline" onClick={() => invoke("dismiss_fp_report", { student: id, category: fp.category, item: fp.item })}>
                      رد
                    </Button>
                  </div>
                ))}
                {studentExemptions.map((ex) => (
                  <div key={`${ex.category}|${ex.item}`} className="flex flex-wrap items-center gap-2 rounded border border-ok/40 bg-ok/10 px-2.5 py-1.5">
                    <Badge tone="ok">معافیت فعال: {ex.category}</Badge>
                    <span className="min-w-0 flex-1 break-all">{ex.item}</span>
                    <Button
                      size="sm"
                      variant="danger"
                      onClick={() => invoke("set_exemption", { student: id, category: ex.category, item: ex.item, allow: false })}
                    >
                      بازپس‌گیری معافیت
                    </Button>
                  </div>
                ))}
              </CardContent>
            </Card>
          )}
          <div className="grid grid-cols-2 gap-2 md:grid-cols-4">
            {[
              ["حضور", `${d.present_pct}%`, d.present_pct >= 95 ? "text-ok" : d.present_pct >= 80 ? "text-warn" : "text-danger"],
              ["غیبت کل", dur(away), away > 0 ? "text-warn" : ""],
              ["بلندترین غیبت", dur(longest), longest > 120_000 ? "text-danger" : ""],
              ["تخلف", String(bad), bad > 0 ? "text-danger" : ""],
            ].map(([l, v, c]) => (
              <Card key={l}>
                <CardContent className="py-3 text-center">
                  <div className={cn("tabular-nums text-2xl font-bold", c)} dir="rtl">{v}</div>
                  <div className="text-xs text-muted-foreground">{l}</div>
                </CardContent>
              </Card>
            ))}
          </div>

          <Card>
            <CardHeader>
              <CardTitle>ارسال نوتیف و سیگنال به دانشجو</CardTitle>
              <div className="flex gap-1.5">
                {d.blue_border && <Badge tone="info">حاشیه آبی روشن</Badge>}
                {d.sound && <Badge tone="warn">آهنگ در حال پخش</Badge>}
              </div>
            </CardHeader>
            <CardContent className="space-y-2.5 text-xs">
              <div className="space-y-2">
                {notifyPreview ? (
                  <div className="min-h-20 rounded-md border bg-muted/40 p-2.5 text-xs">
                    {notifyText.trim() ? <Markdown content={notifyText} /> : <span className="text-muted-foreground">متنی وارد نشده است…</span>}
                  </div>
                ) : (
                  <Textarea
                    rows={3}
                    placeholder="متن نوتیفیکیشن برای این دانشجو (پشتیبانی Markdown: **پررنگ**، *ایتالیک*، `کد`، لیست…)"
                    value={notifyText}
                    onChange={(e) => setNotifyText(e.target.value)}
                  />
                )}
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    ref={imgInputRef}
                    type="file"
                    accept="image/*"
                    className="hidden"
                    onChange={async (e) => {
                      const f = e.target.files?.[0];
                      if (f) {
                        try {
                          setNotifyImg(await compressImageFile(f));
                        } catch (err) {
                          setMsg(String(err));
                        }
                      }
                      e.target.value = "";
                    }}
                  />
                  <Button size="sm" variant="outline" onClick={() => imgInputRef.current?.click()} title="پیوست تصویر">
                    <ImagePlus className="size-3.5" /> پیوست عکس
                  </Button>
                  <Button size="sm" variant="outline" onClick={() => setNotifyPreview((p) => !p)}>
                    {notifyPreview ? <Pencil className="size-3.5" /> : <Eye className="size-3.5" />}
                    {notifyPreview ? "ویرایش" : "پیش‌نمایش"}
                  </Button>
                  <Button
                    size="sm"
                    className="mr-auto"
                    disabled={(!notifyText.trim() && !notifyImg) || signal.isPending}
                    onClick={() => {
                      setNotifyPreview(false);
                      signal.mutate({ notify: notifyText.trim() || undefined, image: notifyImg });
                    }}
                  >
                    <Bell className="size-3.5" /> ارسال نوتیف
                  </Button>
                </div>
              </div>
              {notifyImg && (
                <div className="relative inline-block">
                  <img src={notifyImg} alt="پیش‌نمایش" className="max-h-28 rounded-md border object-contain" />
                  <button
                    type="button"
                    className="absolute -left-2 -top-2 rounded-full bg-danger p-0.5 text-white"
                    onClick={() => setNotifyImg(null)}
                    title="حذف تصویر"
                  >
                    <X className="size-3.5" />
                  </button>
                </div>
              )}
              <div className="flex flex-wrap gap-2">
                <Button
                  size="sm"
                  variant={d.blue_border ? "default" : "outline"}
                  disabled={signal.isPending}
                  onClick={() => signal.mutate({ blueBorder: !d.blue_border })}
                >
                  <Monitor className="size-3.5" /> {d.blue_border ? "بستن حاشیه آبی" : "آبی کردن کنار صفحه"}
                </Button>
                <Button
                  size="sm"
                  variant={d.sound ? "default" : "outline"}
                  disabled={signal.isPending}
                  onClick={() => signal.mutate({ sound: !d.sound })}
                >
                  {d.sound ? <VolumeX className="size-3.5" /> : <Volume2 className="size-3.5" />}
                  {d.sound ? "قطع آهنگ ملایم" : "پخش آهنگ ملایم"}
                </Button>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>فایل‌های آپلودی این دانشجو</CardTitle>
              <div className="flex items-center gap-2">
                <Badge tone="neutral">{studentFiles.length} فایل</Badge>
                {studentFiles.length > 0 && (
                  <Button size="sm" variant="outline" disabled={exportAllFiles.isPending} onClick={() => exportAllFiles.mutate()}>
                    <Download className="size-3.5" /> دانلود همه (ZIP)
                  </Button>
                )}
              </div>
            </CardHeader>
            <CardContent className="p-0">
              {studentFiles.length === 0 ? (
                <p className="p-3 text-xs text-muted-foreground">هنوز فایلی توسط این دانشجو آپلود نشده است</p>
              ) : (
                <div className="divide-y">
                  {studentFiles.map((u) => (
                    <div key={u.id} className="flex items-center gap-2 px-3 py-1.5 text-xs">
                      <span className="min-w-0 flex-1 truncate" dir="ltr" title={u.name}>{u.name}</span>
                      <span className="num text-muted-foreground">{fmtSize(u.size)}</span>
                      <span className="num text-muted-foreground">{clock(u.ts_ms)}</span>
                      <Button size="sm" variant="outline" onClick={() => exportOneFile.mutate(u.id)} title="رمزگشایی و دانلود این فایل">
                        <Upload className="size-3.5 rotate-180" />
                      </Button>
                    </div>
                  ))}
                </div>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>حضور و غیبت در طول آزمون</CardTitle>
              <span className="text-xs text-muted-foreground">{d.running ? "در حال برگزاری" : "پایان‌یافته / شروع نشده"}</span>
            </CardHeader>
            <CardContent>
              <Timeline d={d} />
            </CardContent>
          </Card>

          {(d.offline_requested || d.offline_granted || d.has_offline_log || d.selftest === "failed") && (
            <Card className={(d.offline_requested || d.selftest === "failed") && !d.offline_granted ? "border-warn" : ""}>
              <CardHeader>
                <CardTitle>حالت آفلاین</CardTitle>
                <Badge tone={d.offline_granted ? "info" : "warn"}>{d.offline_granted ? "تأیید شده" : d.offline_requested ? "منتظر تأیید" : d.selftest === "failed" ? "پیشنهاد می‌شود" : "—"}</Badge>
              </CardHeader>
              <CardContent className="flex flex-wrap items-center gap-2 text-xs">
                <span className="text-muted-foreground">
                  با تأیید شما دانشجو بدون شبکه آزمون می‌دهد؛ وضعیت وای‌فای/اترنت/بلوتوث او ثبت می‌شود و لاگ رمزگذاری‌شده بعد از وصل شدن می‌رسد.
                </span>
                {!d.offline_granted ? (
                  <Button size="sm" onClick={() => grant.mutate(true)}>تأیید حالت آفلاین</Button>
                ) : (
                  <Button size="sm" variant="outline" onClick={() => grant.mutate(false)}>لغو</Button>
                )}
                {d.has_offline_log && <Button size="sm" variant="outline" onClick={() => saveLog.mutate()}>ذخیره‌ی لاگ آفلاین (CSV)</Button>}
              </CardContent>
            </Card>
          )}

          <div className="grid gap-3 lg:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle>غیبت‌ها</CardTitle>
                <span className="num text-xs text-muted-foreground">{gone.length}</span>
              </CardHeader>
              <div className="max-h-[45vh] divide-y overflow-auto">
                {gone.length === 0 && <p className="p-3 text-xs text-muted-foreground">غیبتی ثبت نشده</p>}
                {gone.map(([s, e], i) => (
                  <div key={i} className="flex items-center gap-2 px-3 py-1.5 text-xs">
                    <span className="num">{clock(s)} تا {clock(e)}</span>
                    <Badge tone={e - s >= 120_000 ? "danger" : "warn"}>{dur(e - s)}</Badge>
                  </div>
                ))}
              </div>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>تخلف‌ها و رویدادها</CardTitle>
                <span className="num text-xs text-muted-foreground">{d.events.length}</span>
              </CardHeader>
              <div className="max-h-[45vh] divide-y overflow-auto">
                {d.events.length === 0 && <p className="p-3 text-xs text-muted-foreground">رویدادی ثبت نشده</p>}
                {[...d.events].reverse().map(row)}
              </div>
            </Card>
          </div>
        </>
      )}
    </div>
  );
}
