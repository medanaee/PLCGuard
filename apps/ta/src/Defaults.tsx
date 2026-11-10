import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { useMutation } from "@tanstack/react-query";
import { Button, Card, CardContent, CardHeader, CardTitle, Label, Textarea } from "@plcguard/ui";

const lines = (s: string) => s.split(/[\n,]+/).map((x) => x.trim()).filter(Boolean);

/** The saved default list of allowed sites: starts every new exam, and is merged between all TAs. */
export function Defaults() {
  const [text, setText] = useState("");
  const [loaded, setLoaded] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);

  const load = () => invoke<string[]>("default_allowlist").then((l) => { setText(l.join("\n")); setLoaded(true); });
  useEffect(() => { load(); }, []);

  const save = useMutation({
    mutationFn: () => invoke<number>("save_default_allowlist", { list: lines(text) }),
    onSuccess: (n) => setMsg(n ? `${n} تغییر ذخیره شد و با TAهای دیگر همگام می‌شود` : "تغییری نسبت به لیست ذخیره‌شده نبود"),
    onError: (e) => setMsg(String(e)),
  });

  return (
    <div className="mx-auto max-w-2xl space-y-3">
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
