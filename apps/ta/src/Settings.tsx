import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { useMutation } from "@tanstack/react-query";
import { Download, ExternalLink, FolderOpen, Users } from "lucide-react";
import { Button, Card, CardContent, CardHeader, CardTitle, ConfirmDialog, Input, Label, Textarea } from "@plcguard/ui";
import { useStore, type Snapshot } from "./store";
import type { SavedRoster } from "./Defaults";

const lines = (s: string) => s.split(/[\n,]+/).map((x) => x.trim()).filter(Boolean);

export function Settings({ s }: { s: Snapshot }) {
  const [allow, setAllow] = useState(s.allowlist.join("\n"));
  const [grace, setGrace] = useState(String(s.grace_s));
  const [warn, setWarn] = useState(String(s.silence_warn_s));
  const [tol, setTol] = useState(String(s.presence_tolerance_s));
  const [roster, setRoster] = useState("");
  const [appendText, setAppendText] = useState("");
  const [savedRosters, setSavedRosters] = useState<SavedRoster[]>([]);
  const [peer, setPeer] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const [exportStatus, setExportStatus] = useState<{ label: string; path?: string; isError?: boolean } | null>(null);
  const [confirmReset, setConfirmReset] = useState(false);
  const central = s.is_central;

  useEffect(() => {
    if (central) {
      invoke<SavedRoster[]>("saved_rosters").then(setSavedRosters).catch(() => {});
    }
  }, [central]);

  const spec = useMutation({
    mutationFn: () => invoke("update_spec", { allowlist: lines(allow), graceS: Number(grace) || 15, toleranceS: tol === "" ? 10 : Number(tol), warnS: Number(warn) || 10 }),
    onSuccess: () => setMsg("برای همه‌ی TAها و دانشجوها ارسال شد"),
    onError: (e) => setMsg(String(e)),
  });
  const rost = useMutation({
    mutationFn: (text?: string) => invoke<number>("set_roster", { text: text ?? roster }),
    onSuccess: (n) => setMsg(`کل لیست جایگزین شد: ${n} دانشجو ثبت و بین TAها همگام شد`),
    onError: (e) => setMsg(String(e)),
  });
  const appendRost = useMutation({
    mutationFn: (text: string) => invoke<[number, number]>("append_roster", { text }),
    onSuccess: ([added, total]) => {
      setAppendText("");
      setMsg(added > 0 ? `${added} دانشجوی جدید به لیست اضافه شد (مجموع: ${total} نفر)` : `همه شماره‌ها از قبل در لیست بودند (مجموع: ${total} نفر)`);
    },
    onError: (e) => setMsg(String(e)),
  });
  const decide = useMutation({ mutationFn: (v: { id: string; ok: boolean }) => invoke("decide_join", { taId: v.id, approve: v.ok }) });
  const addPeer = useMutation({ mutationFn: () => invoke("add_peer", { addr: peer }) });
  const refreshAp = useMutation({
    mutationFn: () => invoke<string | null>("refresh_required_bssid"),
    onSuccess: (b) => setMsg(b ? `وای‌فای الزامی ثبت شد: ${b}` : "وای‌فای شناسایی نشد"),
    onError: (e) => setMsg(String(e)),
  });
  const exp = useMutation({
    mutationFn: (kind: string) => invoke<string>("save_export", { kind }),
    onSuccess: (p, kind) => setExportStatus({ label: kind === "summary" ? "فایل خلاصه دانشجوها (CSV) ذخیره شد:" : "فایل همه رویدادها (CSV) ذخیره شد:", path: p }),
    onError: (e) => setExportStatus({ label: String(e), isError: true }),
  });
  const expAll = useMutation({
    mutationFn: () => invoke<string>("export_all_data_zip"),
    onSuccess: (p) => setExportStatus({ label: "زیپ کامل داده‌ها ذخیره شد:", path: p }),
    onError: (e) => setExportStatus({ label: String(e), isError: true }),
  });
  const expReports = useMutation({
    mutationFn: () => invoke<string>("export_reports_zip"),
    onSuccess: (p) => setExportStatus({ label: "زیپ گزارش‌ها ذخیره شد:", path: p }),
    onError: (e) => setExportStatus({ label: String(e), isError: true }),
  });
  const expUploads = useMutation({
    mutationFn: () => invoke<[number, string]>("export_all_uploads"),
    onSuccess: ([n, p]) => setExportStatus({ label: `${n} فایل آپلودی در زیپ ذخیره شد:`, path: p }),
    onError: (e) => setExportStatus({ label: String(e), isError: true }),
  });

  return (
    <div className="grid gap-3 lg:grid-cols-2">
      {msg && <p className="num rounded-md border bg-card p-2 text-xs lg:col-span-2">{msg}</p>}

      {s.pending.length > 0 && (
        <Card className="border-warn lg:col-span-2">
          <CardHeader><CardTitle>درخواست‌های عضویت TA</CardTitle></CardHeader>
          <CardContent className="space-y-2">
            {s.pending.map((p) => (
              <div key={p.ta_id} className="flex items-center gap-2">
                <span>{p.name}</span><span className="num text-xs text-muted-foreground">{p.ta_id}</span>
                <Button size="sm" className="mr-auto" onClick={() => decide.mutate({ id: p.ta_id, ok: true })}>تأیید</Button>
                <Button size="sm" variant="outline" onClick={() => decide.mutate({ id: p.ta_id, ok: false })}>رد</Button>
              </div>
            ))}
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader>
          <CardTitle>سایت‌های مجاز</CardTitle>
          {!central && <span className="text-xs text-muted-foreground">فقط TA مرکزی می‌تواند تغییر دهد</span>}
        </CardHeader>
        <CardContent className="space-y-3">
          <div>
            <Label>هر خط یک دامنه یا IP / شبکه (مثل 10.1.2.0/24). فقط این‌ها و TA باز می‌مانند.</Label>
            <Textarea className="num" dir="ltr" rows={6} disabled={!central} value={allow} onChange={(e) => setAllow(e.target.value)} />
          </div>
          <div className="flex flex-wrap gap-4">
            <div>
              <Label>آنلاین تا … ثانیه بی‌خبری (پیش‌فرض ۱۰) — بعدش «سکوت» (نارنجی)</Label>
              <Input className="num w-28" dir="ltr" disabled={!central} value={warn} onChange={(e) => setWarn(e.target.value.replace(/\D/g, ""))} />
            </div>
            <div>
              <Label>قرمز شدن بعد از … ثانیه بی‌خبری (پیش‌فرض ۱۵) — «مشکوک (قطع)» و حاشیه‌ی قرمز روی لپ‌تاپ دانشجو</Label>
              <Input className="num w-28" dir="ltr" disabled={!central} value={grace} onChange={(e) => setGrace(e.target.value.replace(/\D/g, ""))} />
            </div>
          </div>
          <div>
            <Label>تحمل غیبت کوتاه (ثانیه) — بسته بودن برنامه، سکوت یا خاموشی فایروال کوتاه‌تر از این در حضور و غیبت نادیده گرفته می‌شود (پیش‌فرض ۱۰). با تغییر آن، حضور کل آزمون دوباره حساب می‌شود.</Label>
            <Input className="num w-28" dir="ltr" disabled={!central} value={tol} onChange={(e) => setTol(e.target.value.replace(/\D/g, ""))} />
          </div>
          {central && <Button onClick={() => spec.mutate()}>اعمال برای همه</Button>}
          <div className="border-t pt-3 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-muted-foreground">وای‌فای الزامی TA مرکزی (SSID):</span>
              <span className="num font-semibold" dir="ltr">{s.required_ssid ?? "شناسایی نشده (وای‌فای خاموش)"}</span>
              {central && (
                <Button size="sm" variant="outline" className="mr-auto" disabled={refreshAp.isPending} onClick={() => refreshAp.mutate()}>
                  به‌روزرسانی وای‌فای
                </Button>
              )}
            </div>
            <p className="mt-1 text-muted-foreground">
              دانشجوها فقط در صورتی می‌توانند متصل شوند که به همین شبکه‌ی وای‌فای (۲.۴ یا ۵ گیگاهرتز) متصل باشند.
            </p>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader><CardTitle>لیست دانشجوها</CardTitle><span className="num text-xs text-muted-foreground">{s.roster_count} نفر</span></CardHeader>
        <CardContent className="space-y-2">
          {central ? (
            <>
              {savedRosters.length > 0 && (
                <div className="space-y-1.5 rounded-md border bg-muted/30 p-2">
                  <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
                    <Users className="size-3.5" /> ایمپورت سریع از لیست‌های پیش‌فرض:
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {savedRosters.map((r) => (
                      <Button
                        key={r.id}
                        size="sm"
                        variant="outline"
                        disabled={s.phase === "ended" || rost.isPending}
                        onClick={() => {
                          setRoster(r.text);
                          rost.mutate(r.text);
                        }}
                      >
                        {r.name} <span className="num text-muted-foreground">({r.count})</span>
                      </Button>
                    ))}
                  </div>
                </div>
              )}
              <div className="space-y-2 rounded-md border p-2.5">
                <div>
                  <Label className="font-semibold">جایگزینی کل لیست دانشجوها</Label>
                  <p className="mt-0.5 text-[11px] text-muted-foreground">
                    ثبت این بخش کل لیست فعلی را پاک کرده و با لیست زیر جایگزین می‌کند.
                  </p>
                </div>
                <Textarea className="num" dir="ltr" rows={6} placeholder={"810101234,علی رضایی\n810101235,سارا احمدی"} value={roster} onChange={(e) => setRoster(e.target.value)} />
                <Button disabled={!roster.trim() || s.phase === "ended" || rost.isPending} onClick={() => rost.mutate(roster)}>
                  جایگزینی و همگام‌سازی کل لیست
                </Button>
              </div>

              <div className="space-y-2 rounded-md border border-primary/30 bg-primary/5 p-2.5">
                <div>
                  <Label className="font-semibold">افزودن به لیست فعلی (Append)</Label>
                  <p className="mt-0.5 text-[11px] text-muted-foreground">
                    دانشجوهای زیر بدون حذف نفرات قبلی به لیست فعلی اضافه می‌شوند.
                  </p>
                </div>
                <Textarea className="num" dir="ltr" rows={3} placeholder={"810109999,مهدی رضایی"} value={appendText} onChange={(e) => setAppendText(e.target.value)} />
                <Button variant="outline" disabled={!appendText.trim() || s.phase === "ended" || appendRost.isPending} onClick={() => appendRost.mutate(appendText)}>
                  {appendRost.isPending ? "در حال افزودن…" : "افزودن به لیست فعلی"}
                </Button>
              </div>
            </>
          ) : (
            <p className="text-xs text-muted-foreground">لیست از TA مرکزی همگام می‌شود.</p>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader><CardTitle>TAهای متصل</CardTitle></CardHeader>
        <CardContent className="space-y-2">
          {s.peers.length === 0 && <p className="text-xs text-muted-foreground">TA دیگری متصل نیست.</p>}
          {s.peers.map((p) => (
            <div key={p.ta_id} className="flex items-center gap-2 text-xs"><span className="size-2 rounded-full bg-ok" /><span>{p.name}</span><span className="num mr-auto text-muted-foreground">{p.addr}</span></div>
          ))}
          <div className="flex gap-2">
            <Input className="num" dir="ltr" placeholder="ip:port (اتصال دستی)" value={peer} onChange={(e) => setPeer(e.target.value)} />
            <Button variant="outline" disabled={!peer.trim()} onClick={() => addPeer.mutate()}>اتصال</Button>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader><CardTitle>خروجی</CardTitle></CardHeader>
        <CardContent className="space-y-3">
          {exportStatus && (
            <div className={`rounded-md border p-2.5 text-xs space-y-1 ${exportStatus.isError ? "border-danger/40 bg-danger/10 text-danger" : "border-ok/40 bg-ok/10 text-ok"}`}>
              <div className="font-medium">{exportStatus.label}</div>
              {exportStatus.path && (
                <>
                  <div className="num select-all break-all rounded bg-background/70 px-2 py-1 text-foreground" dir="ltr">
                    {exportStatus.path}
                  </div>
                  <div className="flex flex-wrap gap-1.5 pt-1">
                    <Button size="sm" variant="outline" onClick={() => invoke("open_file", { path: exportStatus.path }).catch(() => {})}>
                      <ExternalLink className="size-3.5" /> باز کردن فایل
                    </Button>
                    <Button size="sm" variant="outline" onClick={() => invoke("open_folder", { path: exportStatus.path }).catch(() => {})}>
                      <FolderOpen className="size-3.5" /> باز کردن پوشه
                    </Button>
                  </div>
                </>
              )}
            </div>
          )}
          <div className="flex flex-wrap gap-2">
            <Button
              variant="danger"
              className="mr-auto order-last"
              onClick={() => setConfirmReset(true)}
            >
              خروج و پاک‌کردن آزمون
            </Button>
            <Button onClick={() => expAll.mutate()} disabled={expAll.isPending}><Download className="size-3.5" /> دانلود همه داده‌ها (ZIP کامل)</Button>
            <Button variant="outline" onClick={() => expReports.mutate()} disabled={expReports.isPending}><Download className="size-3.5" /> دانلود گزارش‌ها بدون فایل (ZIP)</Button>
            <Button variant="outline" onClick={() => expUploads.mutate()} disabled={expUploads.isPending}><Download className="size-3.5" /> دانلود فایل‌های آپلودی (ZIP)</Button>
            <Button variant="outline" onClick={() => exp.mutate("summary")}><Download className="size-3.5" /> خلاصه دانشجوها (CSV)</Button>
            <Button variant="outline" onClick={() => exp.mutate("events")}><Download className="size-3.5" /> همه رویدادها (CSV)</Button>
          </div>
        </CardContent>
      </Card>
      <ConfirmDialog
        open={confirmReset}
        onOpenChange={setConfirmReset}
        title="خروج و پاک‌کردن آزمون"
        description="کلیدها، لیست دانشجوها و همه رویدادهای این دستگاه پاک می‌شود (پیش‌فرض‌های ذخیره‌شده می‌مانند). مطمئن شوید قبلاً خروجی گرفته‌اید."
        confirmText="پاک‌کردن و خروج"
        variant="danger"
        onConfirm={() => invoke("reset_exam").then(async () => useStore.getState().setSnap(await invoke("get_snapshot")))}
      />
    </div>
  );
}
