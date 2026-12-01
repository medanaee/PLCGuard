import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { useMutation } from "@tanstack/react-query";
import { Button, Card, CardContent, CardHeader, CardTitle, Input, Label, Textarea } from "@plcguard/ui";

const lines = (s: string) => s.split(/[\n,]+/).map((x) => x.trim()).filter(Boolean);

interface DefaultParams {
  heartbeat_s: number;
  silence_warn_s: number;
  grace_s: number;
  presence_tolerance_s: number;
  max_upload_mb: number;
}

const FACTORY_PARAMS: DefaultParams = {
  heartbeat_s: 3,
  silence_warn_s: 10,
  grace_s: 15,
  presence_tolerance_s: 10,
  max_upload_mb: 20,
};

/** The saved default list of allowed sites & exam timers: starts every new exam, survives reset_exam. */
export function Defaults() {
  const [text, setText] = useState("");
  const [loaded, setLoaded] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);

  const [params, setParams] = useState<DefaultParams>(FACTORY_PARAMS);
  const [paramsLoaded, setParamsLoaded] = useState(false);
  const [paramsMsg, setParamsMsg] = useState<string | null>(null);

  const load = () => invoke<string[]>("default_allowlist").then((l) => { setText(l.join("\n")); setLoaded(true); });
  const loadParams = () => invoke<DefaultParams>("default_params").then((p) => { setParams(p); setParamsLoaded(true); });
  useEffect(() => {
    load();
    loadParams();
  }, []);

  const save = useMutation({
    mutationFn: () => invoke<number>("save_default_allowlist", { list: lines(text) }),
    onSuccess: (n) => setMsg(n ? `${n} تغییر ذخیره شد و با TAهای دیگر همگام می‌شود` : "تغییری نسبت به لیست ذخیره‌شده نبود"),
    onError: (e) => setMsg(String(e)),
  });

  const saveParams = useMutation({
    mutationFn: (p: DefaultParams) => invoke<DefaultParams>("save_default_params", { params: p }),
    onSuccess: (clean) => {
      setParams(clean);
      setParamsMsg("تنظیمات پیش‌فرض ذخیره شد و از آزمون بعدی اعمال می‌شود");
    },
    onError: (e) => setParamsMsg(String(e)),
  });

  const num = (v: string, fallback: number) => {
    const n = parseInt(v, 10);
    return Number.isFinite(n) ? n : fallback;
  };

  return (
    <div className="mx-auto max-w-2xl space-y-4">
      <Card>
        <CardHeader>
          <CardTitle>پیش‌فرض‌ها — زمان‌ها و سقف آپلود</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <p className="text-xs text-muted-foreground">
            این مقادیر هنگام ساخت هر آزمون جدید به‌صورت خودکار اعمال می‌شوند و با «خروج و پاک‌کردن آزمون» پاک نمی‌شوند.
          </p>
          {paramsMsg && <p className="num rounded-md border bg-card p-2 text-xs">{paramsMsg}</p>}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <Label>آنلاین تا چند ثانیه بی‌خبری (نارنجی)</Label>
              <Input
                className="num"
                dir="ltr"
                type="number"
                min={5}
                max={600}
                disabled={!paramsLoaded}
                value={params.silence_warn_s}
                onChange={(e) => setParams({ ...params, silence_warn_s: num(e.target.value, 10) })}
              />
            </div>
            <div>
              <Label>قرمز شدن پس از چند ثانیه بی‌خبری</Label>
              <Input
                className="num"
                dir="ltr"
                type="number"
                min={10}
                max={1200}
                disabled={!paramsLoaded}
                value={params.grace_s}
                onChange={(e) => setParams({ ...params, grace_s: num(e.target.value, 15) })}
              />
            </div>
            <div>
              <Label>تحمل غیبت کوتاه در درصد حضور (ثانیه)</Label>
              <Input
                className="num"
                dir="ltr"
                type="number"
                min={0}
                max={600}
                disabled={!paramsLoaded}
                value={params.presence_tolerance_s}
                onChange={(e) => setParams({ ...params, presence_tolerance_s: num(e.target.value, 10) })}
              />
            </div>
            <div>
              <Label>فاصله‌ی ارسال وضعیت / Heartbeat (ثانیه)</Label>
              <Input
                className="num"
                dir="ltr"
                type="number"
                min={1}
                max={60}
                disabled={!paramsLoaded}
                value={params.heartbeat_s}
                onChange={(e) => setParams({ ...params, heartbeat_s: num(e.target.value, 3) })}
              />
            </div>
            <div>
              <Label>سقف حجم هر فایل آپلودی دانشجو (MB)</Label>
              <Input
                className="num"
                dir="ltr"
                type="number"
                min={1}
                max={500}
                disabled={!paramsLoaded}
                value={params.max_upload_mb}
                onChange={(e) => setParams({ ...params, max_upload_mb: num(e.target.value, 20) })}
              />
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button onClick={() => saveParams.mutate(params)} disabled={!paramsLoaded || saveParams.isPending}>
              ذخیره
            </Button>
            <Button variant="ghost" onClick={() => { setParamsMsg(null); loadParams(); }}>
              بازگردانی آخرین ذخیره
            </Button>
            <Button variant="ghost" onClick={() => { setParams(FACTORY_PARAMS); setParamsMsg("مقادیر استاندارد جایگذاری شد (برای ثبت روی ذخیره بزنید)"); }}>
              مقادیر استاندارد
            </Button>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>پیش‌فرض‌ها — سایت‌های مجاز</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <p className="text-xs text-muted-foreground">
            این لیست هنگام ساخت هر آزمون جدید آماده است. بین همه‌ی TAهایی که وصل می‌شوند ادغام و همگام می‌شود: چیزی که یکی اضافه کند برای همه
            می‌آید، و چیزی که یکی حذف کند از همه حذف می‌شود. با «خروج و پاک‌کردن آزمون» پاک نمی‌شود.
          </p>
          {msg && <p className="num rounded-md border bg-card p-2 text-xs">{msg}</p>}
          <div>
            <Label>هر خط یک دامنه یا IP / شبکه</Label>
            <Textarea className="num" dir="ltr" rows={10} disabled={!loaded} value={text} onChange={(e) => setText(e.target.value)} />
          </div>
          <div className="flex gap-2">
            <Button onClick={() => save.mutate()} disabled={!loaded}>ذخیره</Button>
            <Button variant="ghost" onClick={() => load()}>بازگردانی آخرین ذخیره</Button>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
