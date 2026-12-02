//! Pure-Rust ZIP archive and HTML/TXT report generator for TA exports.
//! Zero external crates required (stays compatible with `--locked` builds).

use crate::{StudentDetail, StudentRow, TaEngine};
use std::collections::HashSet;
use std::path::Path;

// ------------------------------------------------------------------ CRC-32

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if (crc & 1) != 0 { (crc >> 1) ^ 0xedb8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

// ------------------------------------------------------------------ ZIP writer (STORED, UTF-8)

struct ZipEntry {
    name: Vec<u8>,
    crc: u32,
    size: u32,
    offset: u32,
}

struct ZipWriter {
    buf: Vec<u8>,
    entries: Vec<ZipEntry>,
    seen: HashSet<String>,
}

impl ZipWriter {
    fn new() -> Self {
        ZipWriter { buf: Vec::new(), entries: Vec::new(), seen: HashSet::new() }
    }

    fn unique_name(&mut self, raw: &str) -> String {
        let mut name = raw.replace('\\', "/");
        if self.seen.insert(name.clone()) {
            return name;
        }
        let (stem, ext) = match name.rsplit_once('.') {
            Some((a, b)) if !b.contains('/') => (a.to_string(), format!(".{b}")),
            _ => (name.clone(), String::new()),
        };
        for i in 2..10_000 {
            let cand = format!("{stem}_{i}{ext}");
            if self.seen.insert(cand.clone()) {
                name = cand;
                break;
            }
        }
        name
    }

    fn add_file(&mut self, path: &str, data: &[u8]) {
        let name_str = self.unique_name(path);
        let name = name_str.into_bytes();
        let crc = crc32(data);
        let size = data.len() as u32;
        let offset = self.buf.len() as u32;

        // Local file header (PK\x03\x04), flags = 0x0800 (UTF-8 filenames), method = 0 (STORED)
        self.buf.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        self.buf.extend_from_slice(&20u16.to_le_bytes()); // version needed
        self.buf.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 flag
        self.buf.extend_from_slice(&0u16.to_le_bytes()); // method: stored
        self.buf.extend_from_slice(&0u16.to_le_bytes()); // mod time
        self.buf.extend_from_slice(&0u16.to_le_bytes()); // mod date
        self.buf.extend_from_slice(&crc.to_le_bytes());
        self.buf.extend_from_slice(&size.to_le_bytes());
        self.buf.extend_from_slice(&size.to_le_bytes());
        self.buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
        self.buf.extend_from_slice(&0u16.to_le_bytes()); // extra len
        self.buf.extend_from_slice(&name);
        self.buf.extend_from_slice(data);

        self.entries.push(ZipEntry { name, crc, size, offset });
    }

    fn finish(mut self) -> Vec<u8> {
        let cd_offset = self.buf.len() as u32;
        for e in &self.entries {
            self.buf.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            self.buf.extend_from_slice(&20u16.to_le_bytes()); // version made by
            self.buf.extend_from_slice(&20u16.to_le_bytes()); // version needed
            self.buf.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8
            self.buf.extend_from_slice(&0u16.to_le_bytes()); // stored
            self.buf.extend_from_slice(&0u16.to_le_bytes());
            self.buf.extend_from_slice(&0u16.to_le_bytes());
            self.buf.extend_from_slice(&e.crc.to_le_bytes());
            self.buf.extend_from_slice(&e.size.to_le_bytes());
            self.buf.extend_from_slice(&e.size.to_le_bytes());
            self.buf.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
            self.buf.extend_from_slice(&0u16.to_le_bytes()); // extra
            self.buf.extend_from_slice(&0u16.to_le_bytes()); // comment
            self.buf.extend_from_slice(&0u16.to_le_bytes()); // disk start
            self.buf.extend_from_slice(&0u16.to_le_bytes()); // int attrs
            self.buf.extend_from_slice(&0u32.to_le_bytes()); // ext attrs
            self.buf.extend_from_slice(&e.offset.to_le_bytes());
            self.buf.extend_from_slice(&e.name);
        }
        let cd_size = self.buf.len() as u32 - cd_offset;
        let count = self.entries.len() as u16;
        // End of central directory (PK\x05\x06)
        self.buf.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        self.buf.extend_from_slice(&0u16.to_le_bytes());
        self.buf.extend_from_slice(&0u16.to_le_bytes());
        self.buf.extend_from_slice(&count.to_le_bytes());
        self.buf.extend_from_slice(&count.to_le_bytes());
        self.buf.extend_from_slice(&cd_size.to_le_bytes());
        self.buf.extend_from_slice(&cd_offset.to_le_bytes());
        self.buf.extend_from_slice(&0u16.to_le_bytes());
        self.buf
    }
}

// ------------------------------------------------------------------ TXT & HTML reports

fn esc_html(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn status_fa(status: &str, never_joined: bool) -> (&'static str, &'static str) {
    if never_joined {
        return ("غایب (عدم ورود)", "bad");
    }
    match status {
        "online" => ("آنلاین", "ok"),
        "finished" => ("پایان آزمون", "info"),
        "silent" => ("سکوت", "warn"),
        "paused" => ("توقف موقت", "info"),
        "offline" => ("آفلاین مجاز", "info"),
        "violation" => ("تخلف", "bad"),
        "nofw" => ("فایروال خاموش", "bad"),
        "suspect" => ("مشکوک (قطع)", "bad"),
        "closed" => ("برنامه بسته شد", "bad"),
        "absent" => ("غایب", "bad"),
        "left" => ("خارج شد", "warn"),
        "waiting" => ("منتظر ورود", "muted"),
        _ => ("نامشخص", "muted"),
    }
}

fn kind_fa(kind: &str) -> (&'static str, &'static str) {
    match kind {
        "violation" => ("تخلف", "bad"),
        "overlay" => ("پنجره قرمز", "bad"),
        "app_closing" => ("بستن برنامه", "bad"),
        "firewall" => ("فایروال", "warn"),
        "selftest" => ("تست فایروال", "info"),
        "gap_long" => ("قطعی طولانی", "warn"),
        "gap_short" => ("قطعی کوتاه", "muted"),
        "hello" => ("ورود", "info"),
        "final_log" => ("گزارش نهایی", "ok"),
        "offline_request" => ("درخواست آفلاین", "warn"),
        "offline_log" => ("لاگ آفلاین", "info"),
        "netchange" => ("تغییر شبکه", "warn"),
        "ta_notify" => ("پیام TA", "info"),
        _ => ("رویداد", "muted"),
    }
}

fn fmt_dur_fa(ms: i64) -> String {
    let s = (ms.max(0) + 500) / 1000;
    if s < 60 {
        format!("{s} ثانیه")
    } else {
        let m = s / 60;
        let rem = s % 60;
        if m < 60 {
            if rem == 0 { format!("{m} دقیقه") } else { format!("{m} دقیقه و {rem} ثانیه") }
        } else {
            format!("{} ساعت و {} دقیقه", m / 60, m % 60)
        }
    }
}

/// Computes absence intervals `(start_ms, end_ms)` for a student (excluding exam pause intervals);
/// if they never joined, counts 1 full-exam absence.
fn compute_absences(row: &StudentRow, detail: &StudentDetail) -> (Vec<(i64, i64)>, bool) {
    let never_joined = row.last_seen_ms == 0 && detail.present.is_empty();
    if never_joined {
        let span_end = detail.to_ms.max(detail.from_ms);
        return (vec![(detail.from_ms, span_end)], true);
    }
    let mut covered: Vec<(i64, i64)> = detail.present.iter().chain(detail.paused.iter()).copied().collect();
    covered.sort();
    let mut merged: Vec<(i64, i64)> = Vec::new();
    for (s, e) in covered {
        if let Some(last) = merged.last_mut() {
            if s <= last.1 + 1000 {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }
    let mut out = Vec::new();
    let mut cur = detail.from_ms;
    for (s, e) in merged {
        if s > cur + 1000 {
            out.push((cur, s));
        }
        cur = cur.max(e);
    }
    if detail.to_ms > cur + 1000 {
        out.push((cur, detail.to_ms));
    }
    (out, false)
}

fn render_report_txt(exam_name: &str, row: &StudentRow, detail: &StudentDetail, upload_names: &[String]) -> String {
    let (absences, never_joined) = compute_absences(row, detail);
    let mut out = String::new();
    out.push_str("=== PLCGuard Report ===\n");
    out.push_str(&format!("Exam: {exam_name}\n"));
    out.push_str(&format!("Student ID: {}\n", row.id));
    out.push_str(&format!("Name: {}\n", if row.name.is_empty() { "-" } else { &row.name }));
    out.push_str(&format!("Status: {}\n", if never_joined { "absent (never joined)" } else { &row.status }));
    out.push_str(&format!("Presence: {}%\n", if never_joined { 0 } else { detail.present_pct as u32 }));
    out.push_str(&format!("Absences: {}{}\n", absences.len(), if never_joined { " (full exam - never joined)" } else { "" }));
    out.push_str(&format!("Firewall: {} | Self-test: {}\n", detail.firewall, detail.selftest));
    out.push_str(&format!("Violations: {} | Gaps (long/short): {}/{} | Restarts: {}\n", row.violations, row.gaps_long, row.gaps_short, row.restarts));
    if !upload_names.is_empty() {
        out.push_str(&format!("Uploaded files ({}): {}\n", upload_names.len(), upload_names.join(", ")));
    }
    out.push_str("\n--- Events ---\n");
    for e in &detail.events {
        out.push_str(&format!("[{}] {} | {} | {}\n", e.ts_ms, e.kind, e.process, e.detail));
    }
    out
}

fn render_report_html(
    exam_name: &str,
    row: &StudentRow,
    detail: &StudentDetail,
    upload_names: &[String],
    has_index: bool,
    include_uploads: bool,
) -> String {
    let (absences, never_joined) = compute_absences(row, detail);
    let (st_label, st_tone) = status_fa(&row.status, never_joined);
    let pct = if never_joined { 0u32 } else { detail.present_pct.round().clamp(0.0, 100.0) as u32 };
    let total = (detail.to_ms - detail.from_ms).max(1) as f64;

    let mut segs = String::new();
    if never_joined {
        segs.push_str("<div class='never'>غیبت کامل — دانشجو در این آزمون وارد نشد</div>");
    } else {
        for &(s, e) in &detail.paused {
            let left = ((s - detail.from_ms).max(0) as f64 / total) * 100.0;
            let width = (((e - s).max(0) as f64 / total) * 100.0).max(0.4);
            segs.push_str(&format!(
                "<div class='seg-pause' style='left:{left:.2}%;width:{width:.2}%' title='توقف موقت ({})'></div>",
                esc_html(&fmt_dur_fa(e - s))
            ));
        }
        for &(s, e) in &detail.present {
            let left = ((s - detail.from_ms).max(0) as f64 / total) * 100.0;
            let width = (((e - s).max(0) as f64 / total) * 100.0).max(0.4);
            segs.push_str(&format!(
                "<div class='seg' style='left:{left:.2}%;width:{width:.2}%' title='حاضر ({})'></div>",
                esc_html(&fmt_dur_fa(e - s))
            ));
        }
        for e in &detail.events {
            let mcls = match e.kind.as_str() {
                "violation" | "overlay" | "app_closing" => "m-bad",
                "hello" => "m-info",
                "firewall" | "netchange" | "gap_long" => "m-warn",
                _ => continue,
            };
            let left = (((e.ts_ms - detail.from_ms).max(0) as f64 / total) * 100.0).clamp(0.0, 99.6);
            let (kl, _) = kind_fa(&e.kind);
            segs.push_str(&format!(
                "<div class='pin {mcls}' style='left:{left:.2}%' title='{}: {}'></div>",
                esc_html(kl),
                esc_html(&e.detail)
            ));
        }
    }

    let mut ticks = String::new();
    for i in 0..=4 {
        let t = detail.from_ms + ((detail.to_ms - detail.from_ms) * i) / 4;
        ticks.push_str(&format!("<span class='ts' data-ts='{t}'>—</span>"));
    }

    let mut abs_rows = String::new();
    if absences.is_empty() {
        abs_rows.push_str("<tr><td colspan='3' class='muted'>غیبتی ثبت نشده است</td></tr>");
    } else {
        for (idx, &(s, e)) in absences.iter().enumerate() {
            let note = if never_joined {
                "غیبت کامل (عدم ورود به آزمون)".to_string()
            } else {
                fmt_dur_fa(e - s)
            };
            abs_rows.push_str(&format!(
                "<tr><td class='num'>{}</td><td><span class='ts' data-ts='{s}'>—</span> تا <span class='ts' data-ts='{e}'>—</span></td><td><span class='pill {}'>{}</span></td></tr>",
                idx + 1,
                if never_joined || e - s >= 120_000 { "bad" } else { "warn" },
                esc_html(&note)
            ));
        }
    }

    let mut ev_rows = String::new();
    if detail.events.is_empty() {
        ev_rows.push_str("<tr><td colspan='4' class='muted'>رویدادی ثبت نشده است</td></tr>");
    } else {
        for e in &detail.events {
            let (kl, tone) = kind_fa(&e.kind);
            let det = if !e.detail.is_empty() {
                e.detail.clone()
            } else if e.ms > 0 {
                fmt_dur_fa(e.ms)
            } else {
                "—".into()
            };
            ev_rows.push_str(&format!(
                "<tr><td class='ts num' data-ts='{}'>—</td><td><span class='pill {tone}'>{}</span></td><td class='num muted'>{}</td><td>{}</td></tr>",
                e.ts_ms,
                esc_html(kl),
                esc_html(if e.process.is_empty() { "—" } else { &e.process }),
                esc_html(&det)
            ));
        }
    }

    let uploads_html = if upload_names.is_empty() {
        "<p class='muted'>فایلی توسط این دانشجو آپلود نشده است.</p>".to_string()
    } else {
        let items: String = upload_names
            .iter()
            .map(|n| {
                let safe = crate::files::sanitize_name(n);
                if include_uploads {
                    format!("<li><a class='file-link' href='Uploads/{}' download>{}</a></li>", esc_html(&safe), esc_html(n))
                } else {
                    format!("<li><span class='file-chip'>{}</span></li>", esc_html(n))
                }
            })
            .collect();
        format!("<ul class='files'>{items}</ul>")
    };

    let back_link = if has_index {
        "<a class='back' href='../index.html'>→ بازگشت به گزارش کلی آزمون</a>"
    } else {
        ""
    };
    let pct_cls = if pct >= 90 { "ok" } else if pct >= 70 { "warn" } else { "bad" };
    let fw_fa = match detail.firewall.as_str() {
        "on" => "فعال",
        "off" => "خاموش",
        _ => "نامشخص",
    };

    format!(
        "<!doctype html><html lang='fa' dir='rtl'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>\
        <title>گزارش {} — {}</title>\
        <link rel='stylesheet' href='https://cdn.jsdelivr.net/gh/rastikerdar/vazirmatn@v33.003/Vazirmatn-font-face.css'>\
        <style>\
        :root{{--bg:#0b0f19;--card:#111827;--soft:#182235;--bd:#243047;--txt:#f1f5f9;--mut:#94a3b8;--ok:#22c55e;--warn:#f59e0b;--bad:#ef4444;--info:#3b82f6;}}\
        *{{box-sizing:border-box}}body{{margin:0;padding:28px 18px;font-family:'Vazirmatn',system-ui,Tahoma,sans-serif;background:radial-gradient(circle at top,#131d33 0%,var(--bg) 55%);color:var(--txt);line-height:1.65}}\
        .wrap{{max-width:980px;margin:0 auto;display:flex;flex-direction:column;gap:16px}}\
        .top{{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px}}\
        .back{{display:inline-flex;align-items:center;gap:6px;padding:7px 14px;border-radius:10px;background:var(--card);border:1px solid var(--bd);color:var(--txt);text-decoration:none;font-size:13px;transition:.2s}}\
        .back:hover{{border-color:var(--info);color:#93c5fd}}\
        .hero{{background:var(--card);border:1px solid var(--bd);border-radius:16px;padding:20px 22px;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:14px}}\
        .hero h1{{margin:0;font-size:20px;font-weight:700}}.sub{{color:var(--mut);font-size:13px;margin-top:4px}}\
        .kpis{{display:grid;grid-template-columns:repeat(auto-fit,minmax(155px,1fr));gap:12px}}\
        .kpi{{background:var(--card);border:1px solid var(--bd);border-radius:14px;padding:14px 16px}}\
        .kpi .l{{font-size:12px;color:var(--mut)}}.kpi .v{{font-size:22px;font-weight:700;margin-top:4px}}\
        .ok{{color:var(--ok)}}.warn{{color:var(--warn)}}.bad{{color:var(--bad)}}.info{{color:#60a5fa}}.muted{{color:var(--mut)}}\
        .card{{background:var(--card);border:1px solid var(--bd);border-radius:16px;padding:18px 20px}}\
        .card h2{{margin:0 0 12px;font-size:15px;font-weight:700;display:flex;align-items:center;justify-content:space-between}}\
        .tl-track{{position:relative;height:38px;border-radius:10px;background:rgba(239,68,68,.2);border:1px solid rgba(239,68,68,.35);overflow:hidden}}\
        .seg{{position:absolute;top:0;bottom:0;background:linear-gradient(180deg,#22c55e,#16a34a);box-shadow:0 0 12px rgba(34,197,94,.35)}}\
        .seg-pause{{position:absolute;top:0;bottom:0;background:linear-gradient(180deg,#38bdf8,#0284c7);opacity:.72}}\
        .never{{position:absolute;inset:0;display:flex;align-items:center;justify-content:center;font-size:13px;font-weight:700;color:#fecaca;background:rgba(220,38,38,.35)}}\
        .pin{{position:absolute;top:0;bottom:0;width:3px;z-index:2}}.m-bad{{background:#ef4444}}.m-warn{{background:#f59e0b}}.m-info{{background:#3b82f6}}\
        .ticks{{display:flex;justify-content:space-between;direction:ltr;font-size:11px;color:var(--mut);margin-top:8px;font-variant-numeric:tabular-nums}}\
        .legend{{display:flex;flex-wrap:wrap;gap:14px;margin-top:10px;font-size:12px;color:var(--mut)}}\
        .lg{{display:inline-flex;align-items:center;gap:6px}}.sw{{width:10px;height:10px;border-radius:3px;display:inline-block}}\
        .pill{{display:inline-flex;align-items:center;padding:2px 10px;border-radius:9999px;font-size:12px;font-weight:600;border:1px solid transparent}}\
        .pill.ok{{background:rgba(34,197,94,.14);border-color:rgba(34,197,94,.35);color:#4ade80}}\
        .pill.warn{{background:rgba(245,158,11,.14);border-color:rgba(245,158,11,.35);color:#fbbf24}}\
        .pill.bad{{background:rgba(239,68,68,.15);border-color:rgba(239,68,68,.4);color:#f87171}}\
        .pill.info{{background:rgba(59,130,246,.15);border-color:rgba(59,130,246,.35);color:#60a5fa}}\
        .pill.muted{{background:rgba(148,163,184,.12);border-color:rgba(148,163,184,.25);color:#cbd5e1}}\
        table{{width:100%;border-collapse:collapse;font-size:13px}}\
        th{{text-align:right;font-weight:600;color:var(--mut);padding:9px 10px;border-bottom:1px solid var(--bd);font-size:12px}}\
        td{{padding:9px 10px;border-bottom:1px solid rgba(36,48,71,.6);vertical-align:middle}}\
        tr:last-child td{{border-bottom:none}}.num{{direction:ltr;unicode-bidi:isolate;font-variant-numeric:tabular-nums}}\
        .files{{list-style:none;padding:0;margin:0;display:flex;flex-wrap:wrap;gap:8px}}\
        .file-link,.file-chip{{display:inline-flex;align-items:center;padding:6px 12px;border-radius:10px;background:var(--soft);border:1px solid var(--bd);color:#93c5fd;text-decoration:none;font-size:13px;direction:ltr}}\
        .file-link:hover{{border-color:var(--info)}}\
        </style></head><body><div class='wrap'>\
        <div class='top'>{back_link}<span class='muted' style='font-size:12px'>PLCGuard — گزارش فردی آزمون</span></div>\
        <div class='hero'><div><h1>{}</h1><div class='sub'>آزمون: <b>{}</b> &nbsp;·&nbsp; شماره دانشجویی: <b class='num'>{}</b></div></div>\
        <span class='pill {st_tone}' style='font-size:13px;padding:5px 14px'>{st_label}</span></div>\
        <div class='kpis'>\
          <div class='kpi'><div class='l'>درصد حضور</div><div class='v {pct_cls}'>{pct}٪</div></div>\
          <div class='kpi'><div class='l'>تعداد غیبت</div><div class='v {}'>{}</div></div>\
          <div class='kpi'><div class='l'>تخلفات</div><div class='v {}'>{}</div></div>\
          <div class='kpi'><div class='l'>فایروال</div><div class='v'>{}</div></div>\
          <div class='kpi'><div class='l'>فایل‌های آپلودی</div><div class='v'>{}</div></div>\
        </div>\
        <div class='card'><h2>خط زمانی حضور و غیبت</h2>\
          <div class='tl-track'>{segs}</div>\
          <div class='ticks'>{ticks}</div>\
          <div class='legend'>\
            <span class='lg'><span class='sw' style='background:#22c55e'></span>حاضر</span>\
            <span class='lg'><span class='sw' style='background:#38bdf8'></span>توقف موقت</span>\
            <span class='lg'><span class='sw' style='background:rgba(239,68,68,.55)'></span>غایب / قطع</span>\
            <span class='lg'><span class='sw' style='background:#ef4444'></span>تخلف / قرمز / بستن برنامه</span>\
            <span class='lg'><span class='sw' style='background:#f59e0b'></span>فایروال / تغییر شبکه</span>\
            <span class='lg'><span class='sw' style='background:#3b82f6'></span>ورود</span>\
          </div>\
        </div>\
        <div class='card'><h2>غیبت‌ها</h2><table><thead><tr><th>#</th><th>بازه زمانی</th><th>مدت / وضعیت</th></tr></thead><tbody>{abs_rows}</tbody></table></div>\
        <div class='card'><h2>فایل‌های آپلودی</h2>{uploads_html}</div>\
        <div class='card'><h2>رویدادها</h2><table><thead><tr><th>زمان</th><th>نوع</th><th>فرآیند</th><th>جزئیات</th></tr></thead><tbody>{ev_rows}</tbody></table></div>\
        </div>\
        <script>document.querySelectorAll('.ts').forEach(el=>{{const t=Number(el.dataset.ts);if(t>0)el.textContent=new Date(t).toLocaleTimeString('fa-IR',{{hour12:false}});}});</script>\
        </body></html>",
        esc_html(&row.id),
        esc_html(exam_name),
        esc_html(if row.name.is_empty() { "دانشجو" } else { &row.name }),
        esc_html(exam_name),
        esc_html(&row.id),
        if absences.is_empty() { "ok" } else { "bad" },
        absences.len(),
        if row.violations == 0 { "ok" } else { "bad" },
        row.violations,
        fw_fa,
        upload_names.len(),
    )
}

struct IndexEntry {
    id: String,
    name: String,
    dir: String,
    status_label: &'static str,
    status_tone: &'static str,
    never_joined: bool,
    pct: u32,
    absences: usize,
    violations: u32,
    uploads: usize,
}

fn render_index_html(exam_name: &str, now_ms: i64, entries: &[IndexEntry]) -> String {
    let total = entries.len();
    let absent_n = entries.iter().filter(|e| e.never_joined).count();
    let viol_n = entries.iter().filter(|e| e.violations > 0).count();
    let present_n = total.saturating_sub(absent_n);
    let total_uploads: usize = entries.iter().map(|e| e.uploads).sum();
    let avg_pct = if total == 0 {
        0
    } else {
        entries.iter().map(|e| e.pct as usize).sum::<usize>() / total
    };

    let mut rows_html = String::new();
    for e in entries {
        let pct_cls = if e.pct >= 90 { "ok" } else if e.pct >= 70 { "warn" } else { "bad" };
        let bar_col = if e.never_joined || e.pct < 70 { "#ef4444" } else if e.pct < 90 { "#f59e0b" } else { "#22c55e" };
        let search_key = format!("{} {}", e.id, e.name).to_lowercase();
        let healthy = !e.never_joined && e.violations == 0 && e.pct >= 90;
        rows_html.push_str(&format!(
            "<tr class='row' data-q='{}' data-absent='{}' data-viol='{}' data-low='{}' data-ok='{}' data-up='{}' onclick=\"location.href='./{}/report.html'\">\
              <td class='num' style='font-weight:700'>{}</td>\
              <td>{}</td>\
              <td><span class='pill {}'>{}</span></td>\
              <td><div class='pbar'><div class='pfill' style='width:{}%;background:{bar_col}'></div></div><span class='num {pct_cls}' style='font-size:12px;font-weight:700'>{}٪</span></td>\
              <td class='num {}'>{}</td>\
              <td class='num {}'>{}</td>\
              <td class='num'>{}</td>\
              <td><a class='open' href='./{}/report.html' onclick='event.stopPropagation()'>مشاهده گزارش ←</a></td>\
            </tr>",
            esc_html(&search_key),
            if e.never_joined { "1" } else { "0" },
            if e.violations > 0 { "1" } else { "0" },
            if e.pct < 90 { "1" } else { "0" },
            if healthy { "1" } else { "0" },
            if e.uploads > 0 { "1" } else { "0" },
            esc_html(&e.dir),
            esc_html(&e.id),
            esc_html(if e.name.is_empty() { "—" } else { &e.name }),
            e.status_tone,
            e.status_label,
            e.pct,
            e.pct,
            if e.absences > 0 { "bad" } else { "muted" },
            e.absences,
            if e.violations > 0 { "bad" } else { "muted" },
            e.violations,
            e.uploads,
            esc_html(&e.dir),
        ));
    }

    format!(
        "<!doctype html><html lang='fa' dir='rtl'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>\
        <title>گزارش کلی آزمون — {}</title>\
        <link rel='stylesheet' href='https://cdn.jsdelivr.net/gh/rastikerdar/vazirmatn@v33.003/Vazirmatn-font-face.css'>\
        <style>\
        :root{{--bg:#0b0f19;--card:#111827;--soft:#182235;--bd:#243047;--txt:#f1f5f9;--mut:#94a3b8;--ok:#22c55e;--warn:#f59e0b;--bad:#ef4444;--info:#3b82f6;}}\
        *{{box-sizing:border-box}}body{{margin:0;padding:28px 18px;font-family:'Vazirmatn',system-ui,Tahoma,sans-serif;background:radial-gradient(circle at top,#131d33 0%,var(--bg) 55%);color:var(--txt);line-height:1.6}}\
        .wrap{{max-width:1160px;margin:0 auto;display:flex;flex-direction:column;gap:16px}}\
        .hero{{background:var(--card);border:1px solid var(--bd);border-radius:18px;padding:22px 24px;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px}}\
        .hero h1{{margin:0;font-size:22px;font-weight:800}}.sub{{font-size:13px;color:var(--mut);margin-top:4px}}\
        .kpis{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px}}\
        .kpi{{background:var(--card);border:1px solid var(--bd);border-radius:14px;padding:14px 16px}}\
        .kpi .l{{font-size:12px;color:var(--mut)}}.kpi .v{{font-size:24px;font-weight:800;margin-top:4px}}\
        .ok{{color:var(--ok)}}.warn{{color:var(--warn)}}.bad{{color:var(--bad)}}.info{{color:#60a5fa}}.muted{{color:var(--mut)}}\
        .bar{{display:flex;flex-wrap:wrap;align-items:center;gap:10px;background:var(--card);border:1px solid var(--bd);border-radius:14px;padding:12px 14px}}\
        .search{{flex:1;min-width:220px;background:var(--soft);border:1px solid var(--bd);border-radius:10px;padding:9px 14px;color:var(--txt);font-family:inherit;font-size:13px;outline:none}}\
        .search:focus{{border-color:var(--info)}}\
        .chips{{display:flex;flex-wrap:wrap;gap:6px}}\
        .chip{{background:var(--soft);border:1px solid var(--bd);color:var(--mut);padding:6px 12px;border-radius:9999px;font-family:inherit;font-size:12px;font-weight:600;cursor:pointer;transition:.15s}}\
        .chip:hover{{color:var(--txt);border-color:#475569}}.chip.on{{background:rgba(59,130,246,.2);border-color:var(--info);color:#93c5fd}}\
        .card{{background:var(--card);border:1px solid var(--bd);border-radius:16px;overflow:hidden}}\
        table{{width:100%;border-collapse:collapse;font-size:13px}}\
        th{{text-align:right;font-weight:600;color:var(--mut);padding:12px 14px;background:rgba(24,34,53,.7);border-bottom:1px solid var(--bd);font-size:12px}}\
        td{{padding:11px 14px;border-bottom:1px solid rgba(36,48,71,.55);vertical-align:middle}}\
        tr.row{{cursor:pointer;transition:background .15s}}tr.row:hover{{background:rgba(59,130,246,.07)}}\
        tr.row:last-child td{{border-bottom:none}}.num{{direction:ltr;unicode-bidi:isolate;font-variant-numeric:tabular-nums}}\
        .pill{{display:inline-flex;align-items:center;padding:3px 10px;border-radius:9999px;font-size:12px;font-weight:600;border:1px solid transparent}}\
        .pill.ok{{background:rgba(34,197,94,.14);border-color:rgba(34,197,94,.35);color:#4ade80}}\
        .pill.warn{{background:rgba(245,158,11,.14);border-color:rgba(245,158,11,.35);color:#fbbf24}}\
        .pill.bad{{background:rgba(239,68,68,.15);border-color:rgba(239,68,68,.4);color:#f87171}}\
        .pill.info{{background:rgba(59,130,246,.15);border-color:rgba(59,130,246,.35);color:#60a5fa}}\
        .pill.muted{{background:rgba(148,163,184,.12);border-color:rgba(148,163,184,.25);color:#cbd5e1}}\
        .pbar{{display:inline-block;width:72px;height:7px;background:#1e293b;border-radius:9999px;overflow:hidden;vertical-align:middle;margin-left:8px}}\
        .pfill{{height:100%;border-radius:9999px}}\
        .open{{color:#60a5fa;text-decoration:none;font-weight:600;font-size:12px}}.open:hover{{text-decoration:underline}}\
        .empty{{padding:28px;text-align:center;color:var(--mut);display:none}}\
        </style></head><body><div class='wrap'>\
        <div class='hero'><div><h1>گزارش کلی آزمون: {}</h1><div class='sub'>تولیدشده توسط PLCGuard &nbsp;·&nbsp; <span id='gen' data-ts='{now_ms}'>—</span></div></div>\
        <div class='sub'>تعداد نمایش‌داده‌شده: <b id='shown' class='num'>{total}</b> از <b class='num'>{total}</b></div></div>\
        <div class='kpis'>\
          <div class='kpi'><div class='l'>کل دانشجوها</div><div class='v'>{total}</div></div>\
          <div class='kpi'><div class='l'>ورودکرده</div><div class='v ok'>{present_n}</div></div>\
          <div class='kpi'><div class='l'>غایب (عدم ورود)</div><div class='v {}'>{absent_n}</div></div>\
          <div class='kpi'><div class='l'>دارای تخلف</div><div class='v {}'>{viol_n}</div></div>\
          <div class='kpi'><div class='l'>میانگین حضور</div><div class='v info'>{avg_pct}٪</div></div>\
          <div class='kpi'><div class='l'>کل فایل‌های آپلودی</div><div class='v'>{total_uploads}</div></div>\
        </div>\
        <div class='bar'>\
          <input id='q' class='search' type='search' placeholder='جستجو بر اساس شماره دانشجویی یا نام…'>\
          <div class='chips'>\
            <button class='chip on' data-f='all'>همه ({total})</button>\
            <button class='chip' data-f='absent'>غایب ({absent_n})</button>\
            <button class='chip' data-f='viol'>تخلف ({viol_n})</button>\
            <button class='chip' data-f='low'>حضور زیر ۹۰٪</button>\
            <button class='chip' data-f='ok'>سالم</button>\
            <button class='chip' data-f='up'>دارای فایل</button>\
          </div>\
        </div>\
        <div class='card'><div style='overflow-x:auto'><table>\
          <thead><tr><th>شماره دانشجویی</th><th>نام</th><th>وضعیت</th><th>حضور</th><th>غیبت</th><th>تخلف</th><th>فایل</th><th>گزارش</th></tr></thead>\
          <tbody id='tb'>{rows_html}</tbody>\
        </table></div><div id='empty' class='empty'>دانشجویی با این فیلتر پیدا نشد.</div></div>\
        </div>\
        <script>\
        const g=document.getElementById('gen');if(g&&Number(g.dataset.ts)>0)g.textContent=new Date(Number(g.dataset.ts)).toLocaleString('fa-IR',{{hour12:false}});\
        let curF='all';const q=document.getElementById('q'),rows=[...document.querySelectorAll('#tb tr.row')],shown=document.getElementById('shown'),empty=document.getElementById('empty');\
        function apply(){{const s=(q.value||'').trim().toLowerCase();let n=0;for(const r of rows){{const mq=!s||(r.dataset.q||'').includes(s);const mf=curF==='all'||r.dataset[curF]==='1';const ok=mq&&mf;r.style.display=ok?'':'none';if(ok)n++;}}shown.textContent=n;empty.style.display=n?'none':'block';}}\
        q.addEventListener('input',apply);\
        document.querySelectorAll('.chip').forEach(b=>b.addEventListener('click',()=>{{document.querySelectorAll('.chip').forEach(x=>x.classList.remove('on'));b.classList.add('on');curF=b.dataset.f;apply();}}));\
        </script></body></html>",
        esc_html(exam_name),
        esc_html(exam_name),
        if absent_n > 0 { "bad" } else { "ok" },
        if viol_n > 0 { "bad" } else { "ok" },
    )
}

fn student_events_csv(detail: &StudentDetail) -> String {
    let mut out = String::from("\u{feff}time_ms,kind,process,detail\n");
    for e in &detail.events {
        out.push_str(&format!("{},{},{},\"{}\"\n", e.ts_ms, e.kind, e.process, e.detail.replace('"', "\"\"")));
    }
    out
}

fn folder_name(sid: &str, name: &str) -> String {
    let clean_name: String = name
        .trim()
        .chars()
        .map(|c| if matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') || c.is_control() { '_' } else { c })
        .collect();
    if clean_name.is_empty() {
        sid.to_string()
    } else {
        format!("{sid}-{clean_name}")
    }
}

// ------------------------------------------------------------------ TaEngine export API

impl TaEngine {
    /// Full ZIP export: per-student `<SID>-<NAME>/` with `report.txt`, `report.html`,
    /// `events.csv`, `offline-log.csv` (if any), AND decrypted uploads inside `<SID>-<NAME>/Uploads/`.
    pub fn export_all_data_zip(&self, out_path: &Path) -> Result<String, String> {
        self.build_export_zip(out_path, true, true)
    }

    /// Reports-only ZIP export: per-student `<SID>-<NAME>/` with `report.txt`, `report.html`,
    /// `events.csv`, `offline-log.csv` (no uploaded files).
    pub fn export_reports_zip(&self, out_path: &Path) -> Result<String, String> {
        self.build_export_zip(out_path, true, false)
    }

    /// Uploads-only ZIP export: per-student `<SID>-<NAME>/<file>` directly inside the student's folder (no `Uploads/` subfolder).
    pub fn export_uploads_zip(&self, out_path: &Path) -> Result<(usize, String), String> {
        let snap = self.snapshot();
        if snap.uploaded_files.is_empty() {
            return Err("هیچ فایلی توسط دانشجوها آپلود نشده است".into());
        }
        let mut names = std::collections::HashMap::new();
        for s in &snap.students {
            names.insert(s.id.clone(), s.name.clone());
        }
        let mut zip = ZipWriter::new();
        let mut count = 0usize;
        for u in &snap.uploaded_files {
            if let Ok((meta, plain)) = self.decrypt_upload_bytes(&u.id) {
                let dir = folder_name(&meta.student_id, names.get(&meta.student_id).map(|s| s.as_str()).unwrap_or(""));
                let fname = crate::files::sanitize_name(&meta.name);
                zip.add_file(&format!("{dir}/{fname}"), &plain);
                count += 1;
            }
        }
        if let Some(p) = out_path.parent() {
            std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
        }
        std::fs::write(out_path, zip.finish()).map_err(|e| format!("ذخیره فایل ZIP ناموفق بود: {e}"))?;
        Ok((count, out_path.to_string_lossy().into_owned()))
    }

    /// Exports all decrypted uploaded files of a single student into a ZIP.
    pub fn export_student_uploads_zip(&self, student_id: &str, out_path: &Path) -> Result<(usize, String), String> {
        let snap = self.snapshot();
        let list: Vec<_> = snap.uploaded_files.iter().filter(|u| u.student_id == student_id).collect();
        if list.is_empty() {
            return Err("این دانشجو فایلی آپلود نکرده است".into());
        }
        let mut zip = ZipWriter::new();
        let mut count = 0usize;
        for u in list {
            if let Ok((meta, plain)) = self.decrypt_upload_bytes(&u.id) {
                let fname = crate::files::sanitize_name(&meta.name);
                zip.add_file(&fname, &plain);
                count += 1;
            }
        }
        if let Some(p) = out_path.parent() {
            std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
        }
        std::fs::write(out_path, zip.finish()).map_err(|e| format!("ذخیره فایل ZIP ناموفق بود: {e}"))?;
        Ok((count, out_path.to_string_lossy().into_owned()))
    }

    /// Exports one student's reports (`report.txt`, `report.html`, `events.csv`, `offline-log.csv`)
    /// and optionally their decrypted uploaded files (`Uploads/...`) into a ZIP.
    pub fn export_student_zip(&self, student_id: &str, out_path: &Path, include_uploads: bool) -> Result<String, String> {
        let snap = self.snapshot();
        let row = snap
            .students
            .iter()
            .find(|r| r.id == student_id)
            .ok_or_else(|| "دانشجو پیدا نشد".to_string())?;
        let dir = folder_name(&row.id, &row.name);
        let stu_uploads: Vec<_> = snap.uploaded_files.iter().filter(|u| u.student_id == row.id).collect();
        let up_names: Vec<String> = stu_uploads.iter().map(|u| u.name.clone()).collect();
        let detail = self.student_detail(&row.id);

        let mut zip = ZipWriter::new();
        zip.add_file(&format!("{dir}/report.txt"), render_report_txt(&snap.exam_name, row, &detail, &up_names).as_bytes());
        zip.add_file(
            &format!("{dir}/report.html"),
            render_report_html(&snap.exam_name, row, &detail, &up_names, false, include_uploads).as_bytes(),
        );
        zip.add_file(&format!("{dir}/events.csv"), student_events_csv(&detail).as_bytes());
        if detail.has_offline_log {
            if let Ok(csv) = self.offline_log_csv(&row.id) {
                zip.add_file(&format!("{dir}/offline-log.csv"), csv.as_bytes());
            }
        }
        if include_uploads {
            for u in stu_uploads {
                if let Ok((meta, plain)) = self.decrypt_upload_bytes(&u.id) {
                    let fname = crate::files::sanitize_name(&meta.name);
                    zip.add_file(&format!("{dir}/Uploads/{fname}"), &plain);
                }
            }
        }
        if let Some(p) = out_path.parent() {
            std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
        }
        std::fs::write(out_path, zip.finish()).map_err(|e| format!("ذخیره فایل ZIP ناموفق بود: {e}"))?;
        Ok(out_path.to_string_lossy().into_owned())
    }

    fn build_export_zip(&self, out_path: &Path, include_reports: bool, include_uploads: bool) -> Result<String, String> {
        let snap = self.snapshot();
        let mut zip = ZipWriter::new();
        let mut index_entries: Vec<IndexEntry> = Vec::new();
        if include_reports {
            zip.add_file("summary.csv", self.export_csv("summary").as_bytes());
            zip.add_file("events.csv", self.export_csv("events").as_bytes());
        }
        for row in &snap.students {
            let dir = folder_name(&row.id, &row.name);
            let stu_uploads: Vec<_> = snap.uploaded_files.iter().filter(|u| u.student_id == row.id).collect();
            let up_names: Vec<String> = stu_uploads.iter().map(|u| u.name.clone()).collect();
            if include_reports {
                let detail = self.student_detail(&row.id);
                let (absences, never_joined) = compute_absences(row, &detail);
                let (st_label, st_tone) = status_fa(&row.status, never_joined);
                let pct = if never_joined { 0 } else { detail.present_pct.round().clamp(0.0, 100.0) as u32 };
                index_entries.push(IndexEntry {
                    id: row.id.clone(),
                    name: row.name.clone(),
                    dir: dir.clone(),
                    status_label: st_label,
                    status_tone: st_tone,
                    never_joined,
                    pct,
                    absences: absences.len(),
                    violations: row.violations,
                    uploads: up_names.len(),
                });
                zip.add_file(&format!("{dir}/report.txt"), render_report_txt(&snap.exam_name, row, &detail, &up_names).as_bytes());
                zip.add_file(
                    &format!("{dir}/report.html"),
                    render_report_html(&snap.exam_name, row, &detail, &up_names, true, include_uploads).as_bytes(),
                );
                zip.add_file(&format!("{dir}/events.csv"), student_events_csv(&detail).as_bytes());
                if detail.has_offline_log {
                    if let Ok(csv) = self.offline_log_csv(&row.id) {
                        zip.add_file(&format!("{dir}/offline-log.csv"), csv.as_bytes());
                    }
                }
            }
            if include_uploads {
                for u in stu_uploads {
                    if let Ok((meta, plain)) = self.decrypt_upload_bytes(&u.id) {
                        let fname = crate::files::sanitize_name(&meta.name);
                        let p = if include_reports { format!("{dir}/Uploads/{fname}") } else { format!("{dir}/{fname}") };
                        zip.add_file(&p, &plain);
                    }
                }
            }
        }
        if include_reports {
            zip.add_file("index.html", render_index_html(&snap.exam_name, snap.now_ms, &index_entries).as_bytes());
        }
        if let Some(p) = out_path.parent() {
            std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
        }
        std::fs::write(out_path, zip.finish()).map_err(|e| format!("ذخیره فایل ZIP ناموفق بود: {e}"))?;
        Ok(out_path.to_string_lossy().into_owned())
    }
}
