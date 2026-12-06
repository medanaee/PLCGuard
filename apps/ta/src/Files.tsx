import { useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { useMutation } from "@tanstack/react-query";
import { Download, ExternalLink, Eye, EyeOff, FolderOpen, FolderUp, Lock, LockOpen, Trash2, Upload } from "lucide-react";
import { Badge, Button, Card, CardContent, CardHeader, CardTitle, Input, Label } from "@plcguard/ui";
import type { Snapshot } from "./store";

const STAGE_CHUNK = 512 * 1024;

function fmtSize(n: number) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

const time = (ms: number) => new Date(ms).toLocaleTimeString("fa-IR", { hour12: false });

async function stageFile(file: File): Promise<string> {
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

export function Files({ s }: { s: Snapshot }) {
  const [maxMb, setMaxMb] = useState(String(s.max_upload_mb || 20));
  const [msg, setMsg] = useState<string | null>(null);
  const [savedPath, setSavedPath] = useState<string | null>(null);
  const [busyAdd, setBusyAdd] = useState(false);
  const [notifyNewFile, setNotifyNewFile] = useState(true);
  const fileRef = useRef<HTMLInputElement>(null);
  const central = s.is_central;

  const toggleVis = useMutation({
    mutationFn: (visible: boolean) => invoke("set_files_visible", { visible }),
    onSuccess: (_, v) => setMsg(v ? "فایل‌ها برای همه قابل مشاهده و دانلود شد" : "فایل‌ها برای همه مخفی شد"),
    onError: (e) => setMsg(String(e)),
  });

  const toggleUp = useMutation({
    mutationFn: (open: boolean) => invoke("set_uploads_open", { open }),
    onSuccess: (_, v) => setMsg(v ? "آپلود دانشجوها باز شد" : "آپلود دانشجوها بسته شد"),
    onError: (e) => setMsg(String(e)),
  });

  const saveMax = useMutation({
    mutationFn: () => invoke("set_max_upload_mb", { maxMb: Math.max(1, Number(maxMb) || 20) }),
    onSuccess: () => setMsg("سقف حجم آپلود ذخیره و برای همه ارسال شد"),
    onError: (e) => setMsg(String(e)),
  });

  const removeFile = useMutation({
    mutationFn: (fileId: string) => invoke("remove_shared_file", { fileId }),
    onError: (e) => setMsg(String(e)),
  });

  const exportOne = useMutation({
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

  const exportAll = useMutation({
    mutationFn: () => invoke<[number, string]>("export_all_uploads"),
    onSuccess: ([n, path]) => {
      setSavedPath(path);
      setMsg(`${n} فایل رمزگشایی و در زیپ ذخیره شد: ${path}`);
    },
    onError: (e) => {
      setSavedPath(null);
      setMsg(String(e));
    },
  });

  const exportStudent = useMutation({
    mutationFn: (studentId: string) => invoke<[number, string]>("export_student_uploads_zip", { studentId }),
    onSuccess: ([n, path]) => {
      setSavedPath(path);
      setMsg(`${n} فایل این دانشجو در زیپ ذخیره شد: ${path}`);
    },
    onError: (e) => {
      setSavedPath(null);
      setMsg(String(e));
    },
  });

  const studentNames = new Map(s.students.map((st) => [st.id, st.name]));
  const groupedUploads = Array.from(
    s.uploaded_files.reduce((map, u) => {
      const arr = map.get(u.student_id) ?? [];
      arr.push(u);
      map.set(u.student_id, arr);
      return map;
    }, new Map<string, typeof s.uploaded_files>()),
  );

  const onPickFiles = async (list: FileList | null) => {
    if (!list || list.length === 0) return;
    setBusyAdd(true);
    setMsg(null);
    try {
      const addedNames: string[] = [];
      for (const f of Array.from(list)) {
        const path = await stageFile(f);
        await invoke("add_shared_file", { name: f.name, path });
        addedNames.push(f.name);
      }
      if (notifyNewFile && addedNames.length > 0) {
        const text =
          addedNames.length === 1
            ? `فایل جدید اضافه شد: ${addedNames[0]}`
            : `${addedNames.length} فایل جدید اضافه شد: ${addedNames.join("، ")}`;
        await invoke("signal_student", { student: "*", notify: text, image: null, blueBorder: null, sound: null }).catch(() => {});
      }
      setMsg(`${list.length} فایل به مخزن دانلود اضافه شد${notifyNewFile ? " و نوتیف ارسال شد" : ""}`);
    } catch (e) {
      setMsg(String(e));
    }
    if (fileRef.current) fileRef.current.value = "";
    setBusyAdd(false);
  };

  return (
    <div className="grid gap-3 lg:grid-cols-2">
      {msg && (
        <div className="num space-y-2 rounded-md border bg-card p-2.5 text-xs lg:col-span-2">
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

      {/* ---- Shared download repository ---- */}
      <Card>
        <CardHeader>
          <CardTitle>مخزن فایل‌های دانلودی (برای دانشجوها)</CardTitle>
          <div className="flex items-center gap-2">
            {s.dl_queued > 0 && <Badge tone="warn">صف دانلود: {s.dl_queued}</Badge>}
            <Badge tone={s.files_visible ? "ok" : "neutral"}>{s.files_visible ? "قابل مشاهده" : "مخفی"}</Badge>
          </div>
        </CardHeader>
        <CardContent className="space-y-3">
          <p className="text-xs text-muted-foreground">
            ابتدا فایل‌ها مخفی هستند. تا زمانی که دکمه‌ی «نمایش فایل‌ها» را نزنید، هیچ دانشجویی لیست را نمی‌بیند و نمی‌تواند دانلود کند. حداکثر ۵ دانلود هم‌زمان انجام می‌شود و بقیه خودکار در صف می‌مانند.
          </p>
          {central && (
            <div className="flex flex-wrap items-center gap-2">
              {s.files_visible ? (
                <Button variant="outline" size="sm" onClick={() => toggleVis.mutate(false)}>
                  <EyeOff className="size-3.5" /> مخفی کردن فایل‌ها
                </Button>
              ) : (
                <Button size="sm" onClick={() => toggleVis.mutate(true)}>
                  <Eye className="size-3.5" /> نمایش فایل‌ها برای همه
                </Button>
              )}
              <input ref={fileRef} type="file" multiple className="hidden" onChange={(e) => onPickFiles(e.target.files)} />
              <Button variant="outline" size="sm" disabled={busyAdd} onClick={() => fileRef.current?.click()}>
                <FolderUp className="size-3.5" /> {busyAdd ? "در حال افزودن…" : "افزودن فایل به مخزن"}
              </Button>
              <label className="flex cursor-pointer items-center gap-1.5 text-xs text-muted-foreground select-none">
                <input
                  type="checkbox"
                  checked={notifyNewFile}
                  onChange={(e) => setNotifyNewFile(e.target.checked)}
                  className="size-3.5 accent-primary"
                />
                ارسال نوتیفیکیشن برای فایل جدید
              </label>
            </div>
          )}
          <div className="divide-y rounded-md border">
            {s.shared_files.length === 0 && <p className="p-4 text-center text-xs text-muted-foreground">هنوز فایلی در مخزن نیست</p>}
            {s.shared_files.map((f) => (
              <div key={f.id} className="flex items-center gap-2 px-3 py-2 text-xs">
                <span className="min-w-0 flex-1 truncate font-medium" dir="ltr" title={f.name}>{f.name}</span>
                <span className="num text-muted-foreground">{fmtSize(f.size)}</span>
                {central && (
                  <Button size="sm" variant="outline" onClick={() => removeFile.mutate(f.id)}>
                    <Trash2 className="size-3.5 text-danger" />
                  </Button>
                )}
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      {/* ---- Encrypted student uploads ---- */}
      <Card>
        <CardHeader>
          <CardTitle>مخزن آپلود دانشجوها (رمزنگاری‌شده)</CardTitle>
          <div className="flex items-center gap-2">
            {s.ul_queued > 0 && <Badge tone="warn">صف آپلود: {s.ul_queued}</Badge>}
            <Badge tone={s.uploads_open ? "ok" : "neutral"}>{s.uploads_open ? "آپلود باز" : "آپلود بسته"}</Badge>
          </div>
        </CardHeader>
        <CardContent className="space-y-3">
          <p className="text-xs text-muted-foreground">
            فایل‌های آپلودی دانشجوها در مسیر و روی دیسک رمزنگاری می‌شوند و فقط توسط TA قابل رمزگشایی هستند. حداکثر ۵ نفر هم‌زمان آپلود می‌کنند و بقیه در صف می‌مانند.
          </p>
          {central && (
            <div className="flex flex-wrap items-end gap-2">
              {s.uploads_open ? (
                <Button variant="danger" size="sm" onClick={() => toggleUp.mutate(false)}>
                  <Lock className="size-3.5" /> بستن آپلود
                </Button>
              ) : (
                <Button size="sm" onClick={() => toggleUp.mutate(true)}>
                  <LockOpen className="size-3.5" /> باز کردن آپلود
                </Button>
              )}
              <div className="flex items-end gap-1.5 mr-auto">
                <div>
                  <Label>سقف حجم (MB)</Label>
                  <Input className="num w-20" dir="ltr" value={maxMb} onChange={(e) => setMaxMb(e.target.value.replace(/\D/g, ""))} />
                </div>
                <Button variant="outline" size="sm" onClick={() => saveMax.mutate()}>ذخیره</Button>
              </div>
            </div>
          )}
          <div className="flex items-center justify-between">
            <span className="text-xs text-muted-foreground">
              تعداد فایل‌های دریافتی: <span className="num font-semibold">{s.uploaded_files.length}</span> ({groupedUploads.length} دانشجو)
            </span>
            {s.uploaded_files.length > 0 && (
              <Button variant="outline" size="sm" disabled={exportAll.isPending} onClick={() => exportAll.mutate()}>
                <Download className="size-3.5" /> ذخیره همه فایل‌ها (ZIP)
              </Button>
            )}
          </div>
          <div className="max-h-96 space-y-2 overflow-auto">
            {s.uploaded_files.length === 0 && (
              <p className="rounded-md border p-4 text-center text-xs text-muted-foreground">هنوز فایلی آپلود نشده است</p>
            )}
            {groupedUploads.map(([sid, files]) => (
              <div key={sid} className="overflow-hidden rounded-md border">
                <div className="flex items-center gap-2 bg-muted/60 px-3 py-1.5 text-xs">
                  <span className="num font-semibold">{sid}</span>
                  <span className="text-muted-foreground">{studentNames.get(sid) || "—"}</span>
                  <Badge tone="neutral">{files.length} فایل</Badge>
                  <Button
                    size="sm"
                    variant="outline"
                    className="mr-auto"
                    disabled={exportStudent.isPending}
                    onClick={() => exportStudent.mutate(sid)}
                  >
                    <Download className="size-3.5" /> دانلود همه فایل‌های این دانشجو (ZIP)
                  </Button>
                </div>
                <div className="divide-y">
                  {files.map((u) => (
                    <div key={u.id} className="flex items-center gap-2 px-3 py-1.5 text-xs">
                      <span className="min-w-0 flex-1 truncate" dir="ltr" title={u.name}>{u.name}</span>
                      <span className="num text-muted-foreground">{fmtSize(u.size)}</span>
                      <span className="num text-muted-foreground">{time(u.ts_ms)}</span>
                      <Button size="sm" variant="outline" onClick={() => exportOne.mutate(u.id)} title="رمزگشایی و ذخیره این فایل">
                        <Upload className="size-3.5 rotate-180" />
                      </Button>
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
