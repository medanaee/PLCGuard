import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { useMutation } from "@tanstack/react-query";
import { ArrowRight, Settings } from "lucide-react";
import { Button, Card, CardContent, CardHeader, CardTitle, Input, Label, Textarea } from "@plcguard/ui";
import { useStore } from "./store";
import { Defaults } from "./Defaults";

const lines = (s: string) => s.split(/[\n,]+/).map((x) => x.trim()).filter(Boolean);

export function Setup() {
  const [name, setName] = useState("");
  const [taName, setTaName] = useState("");
  const [allow, setAllow] = useState("");
  const [room, setRoom] = useState("");
  const [addr, setAddr] = useState("");
  const [joinName, setJoinName] = useState("");
  const [showDefaults, setShowDefaults] = useState(false);

  const loadAllowlist = () => {
    invoke<string[]>("default_allowlist").then((l) => setAllow(l.join("\n")));
  };

  // the saved default list of allowed sites (editable on the "پیش‌فرض‌ها" page)
  useEffect(() => {
    loadAllowlist();
  }, []);

  const refresh = async () => useStore.getState().setSnap(await invoke("get_snapshot"));
  const create = useMutation({
    mutationFn: () => invoke("create_exam", { name, taName, allowlist: lines(allow) }),
    onSuccess: refresh,
  });
  const join = useMutation({
    mutationFn: () => invoke("join_exam", { room: room.trim(), addr, taName: joinName }),
    onSuccess: refresh,
  });

  if (showDefaults) {
    return (
      <div className="mx-auto max-w-4xl space-y-4 p-6">
        <div className="flex items-center justify-between">
          <Button
            variant="ghost"
            onClick={() => {
              setShowDefaults(false);
              loadAllowlist();
            }}
          >
            <ArrowRight className="h-4 w-4" /> بازگشت به ساخت / پیوستن به آزمون
          </Button>
        </div>
        <Defaults />
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-4xl space-y-4 p-6">
      <div className="flex items-center justify-between">
        <div className="text-sm font-semibold text-muted-foreground">PLCGuard — پنل TA</div>
        <Button variant="outline" size="sm" onClick={() => setShowDefaults(true)}>
          <Settings className="h-4 w-4" /> تنظیمات پیش‌فرض
        </Button>
      </div>
      <div className="grid gap-4 md:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>ایجاد آزمون (TA مرکزی)</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <div>
              <Label>نام آزمون</Label>
              <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="میان‌ترم PLC" />
            </div>
            <div>
              <Label>نام شما</Label>
              <Input value={taName} onChange={(e) => setTaName(e.target.value)} />
            </div>
            <div>
              <Label>سایت‌های مجاز (هر خط یک دامنه یا IP / شبکه مثل 10.1.2.0/24)</Label>
              <Textarea className="num" dir="ltr" rows={4} value={allow} onChange={(e) => setAllow(e.target.value)} />
            </div>
            {create.error && <p className="text-xs text-danger">{String(create.error)}</p>}
            <Button className="w-full" disabled={!name.trim() || lines(allow).length === 0 || create.isPending} onClick={() => create.mutate()}>
              {create.isPending ? "در حال ساخت…" : "ساخت آزمون و تولید کد اتاق"}
            </Button>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>پیوستن به آزمون (TA)</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <div>
              <Label>کد اتاق</Label>
              <Input className="num text-center tracking-widest" dir="ltr" placeholder="XXXX-XXXX" maxLength={9} value={room} onChange={(e) => setRoom(e.target.value.toUpperCase())} />
            </div>
            <div>
              <Label>آدرس TA مرکزی (اختیاری — در شبکه محلی خودکار پیدا می‌شود)</Label>
              <Input className="num" dir="ltr" placeholder="خالی = جستجوی خودکار (یا 192.168.1.10)" value={addr} onChange={(e) => setAddr(e.target.value)} disabled={join.isPending} />
            </div>
            <div>
              <Label>نام شما</Label>
              <Input value={joinName} onChange={(e) => setJoinName(e.target.value)} disabled={join.isPending} />
            </div>
            {join.isPending && (
              <p className="text-xs text-warn">
                {addr.trim() ? "منتظر تأیید TA مرکزی…" : "در حال یافتن TA مرکزی و انتظار برای تأیید…"}
              </p>
            )}
            {join.error && <p className="text-xs text-danger">{String(join.error)}</p>}
            <div className="flex gap-2">
              <Button className="flex-1" variant="outline" disabled={!room.trim() || !joinName.trim() || join.isPending} onClick={() => join.mutate()}>
                {join.isPending ? "در انتظار تأیید…" : "درخواست عضویت"}
              </Button>
              {join.isPending && (
                <Button
                  variant="danger"
                  onClick={() => {
                    invoke("cancel_join").catch(() => {});
                    join.reset();
                  }}
                >
                  لغو
                </Button>
              )}
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
