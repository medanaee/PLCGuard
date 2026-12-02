import { useRef, useState } from "react";
import { Bell, Eye, ImagePlus, Pencil, X } from "lucide-react";
import { Button, Dialog, Markdown, Textarea } from "@plcguard/ui";
import { compressImageFile } from "./imageUtil";

export interface NotifyDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description?: string;
  busy?: boolean;
  onSend: (payload: { text?: string; image?: string | null }) => void;
}

/** shadcn-style notification composer dialog supporting Markdown (with live preview) and optional image attachment. */
export function NotifyDialog({ open, onOpenChange, title, description, busy, onSend }: NotifyDialogProps) {
  const [text, setText] = useState("");
  const [img, setImg] = useState<string | null>(null);
  const [preview, setPreview] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const imgRef = useRef<HTMLInputElement>(null);

  const reset = () => {
    setText("");
    setImg(null);
    setPreview(false);
    setErr(null);
  };

  const submit = () => {
    if (!text.trim() && !img) return;
    onSend({ text: text.trim() || undefined, image: img });
    reset();
    onOpenChange(false);
  };

  return (
    <Dialog
      open={open}
      onOpenChange={(v) => {
        if (!v) reset();
        onOpenChange(v);
      }}
      title={title}
      description={description ?? "از Markdown پشتیبانی می‌شود (**پررنگ**، *ایتالیک*، `کد`، لیست و تیتر)"}
      className="max-w-lg"
      footer={
        <>
          <input
            ref={imgRef}
            type="file"
            accept="image/*"
            className="hidden"
            onChange={async (e) => {
              const f = e.target.files?.[0];
              if (f) {
                try {
                  setErr(null);
                  setImg(await compressImageFile(f));
                } catch (ex) {
                  setErr(String(ex));
                }
              }
              e.target.value = "";
            }}
          />
          <Button size="sm" variant="outline" className="ml-auto" onClick={() => imgRef.current?.click()}>
            <ImagePlus className="size-3.5" /> پیوست عکس
          </Button>
          <Button size="sm" variant="outline" onClick={() => setPreview((p) => !p)}>
            {preview ? <Pencil className="size-3.5" /> : <Eye className="size-3.5" />}
            {preview ? "ویرایش" : "پیش‌نمایش"}
          </Button>
          <Button size="sm" disabled={(!text.trim() && !img) || busy} onClick={submit}>
            <Bell className="size-3.5" /> ارسال
          </Button>
        </>
      }
    >
      {preview ? (
        <div className="min-h-28 rounded-md border bg-muted/40 p-3 text-xs">
          {text.trim() ? <Markdown content={text} /> : <span className="text-muted-foreground">متنی وارد نشده است…</span>}
        </div>
      ) : (
        <Textarea
          rows={5}
          placeholder={"متن پیام (با پشتیبانی Markdown)…\nمثال: **۱۰ دقیقه** تا پایان آزمون باقی است."}
          value={text}
          onChange={(e) => setText(e.target.value)}
        />
      )}
      {err && <p className="text-xs text-danger">{err}</p>}
      {img && (
        <div className="relative inline-block">
          <img src={img} alt="پیش‌نمایش" className="max-h-36 rounded-md border object-contain" />
          <button
            type="button"
            className="absolute -left-2 -top-2 rounded-full bg-danger p-0.5 text-white"
            onClick={() => setImg(null)}
            title="حذف تصویر"
          >
            <X className="size-3.5" />
          </button>
        </div>
      )}
    </Dialog>
  );
}
