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

fn render_report_txt(exam_name: &str, row: &StudentRow, detail: &StudentDetail, upload_names: &[String]) -> String {
    let mut out = String::new();
    out.push_str(&format!("=== PLCGuard Report ===\n"));
    out.push_str(&format!("Exam: {exam_name}\n"));
    out.push_str(&format!("Student ID: {}\n", row.id));
    out.push_str(&format!("Name: {}\n", if row.name.is_empty() { "-" } else { &row.name }));
    out.push_str(&format!("Status: {}\n", row.status));
    out.push_str(&format!("Presence: {}%\n", detail.present_pct as u32));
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

fn render_report_html(exam_name: &str, row: &StudentRow, detail: &StudentDetail, upload_names: &[String]) -> String {
    let total = (detail.to_ms - detail.from_ms).max(1) as f64;
    let mut segs = String::new();
    for &(s, e) in &detail.present {
        let left = ((s - detail.from_ms).max(0) as f64 / total) * 100.0;
        let width = ((e - s).max(0) as f64 / total) * 100.0;
        segs.push_str(&format!("<div class='seg' style='left:{left:.2}%;width:{width:.2}%'></div>"));
    }
    let mut rows = String::new();
    for e in &detail.events {
        let cls = match e.kind.as_str() {
            "violation" | "overlay" | "app_closing" => "bad",
            "gap_long" | "netchange" => "warn",
            _ => "",
        };
        rows.push_str(&format!(
            "<tr class='{cls}'><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            e.ts_ms,
            esc_html(&e.kind),
            esc_html(&e.process),
            esc_html(&e.detail)
        ));
    }
    let uploads_html = if upload_names.is_empty() {
        "<p class='muted'>فایلی آپلود نشده است</p>".to_string()
    } else {
        format!(
            "<ul>{}</ul>",
            upload_names.iter().map(|n| format!("<li>{}</li>", esc_html(n))).collect::<String>()
        )
    };
    format!(
        "<!doctype html><html lang='fa' dir='rtl'><head><meta charset='utf-8'><title>گزارش {}</title>\
        <link rel='stylesheet' href='https://cdn.jsdelivr.net/gh/rastikerdar/vazirmatn@v33.003/Vazirmatn-font-face.css'>\
        <style>body{{font-family:'Vazirmatn',Tahoma,sans-serif;background:#0f172a;color:#e2e8f0;margin:24px}}\
        .card{{background:#1e293b;border-radius:10px;padding:18px;max-width:920px;margin:auto;border:1px solid #334155}}\
        .grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin:14px 0}}\
        .box{{background:#0f172a;padding:10px;border-radius:8px}}.lbl{{font-size:12px;color:#94a3b8}}.val{{font-size:18px;font-weight:bold;margin-top:4px}}\
        .bar{{position:relative;height:28px;background:#334155;border-radius:6px;overflow:hidden;margin:12px 0}}\
        .seg{{position:absolute;top:0;bottom:0;background:#22c55e}}\
        table{{width:100%;border-collapse:collapse;font-size:13px;margin-top:12px}}th,td{{border-bottom:1px solid #334155;padding:6px 8px;text-align:right}}\
        tr.bad td{{color:#f87171}}tr.warn td{{color:#fbbf24}}.muted{{color:#94a3b8;font-size:13px}}</style></head>\
        <body><div class='card'><h2>گزارش آزمون: {}</h2>\
        <p>شماره دانشجویی: <b>{}</b> — نام: <b>{}</b></p>\
        <div class='grid'>\
          <div class='box'><div class='lbl'>وضعیت</div><div class='val'>{}</div></div>\
          <div class='box'><div class='lbl'>درصد حضور</div><div class='val'>{}٪</div></div>\
          <div class='box'><div class='lbl'>تخلفات</div><div class='val'>{}</div></div>\
          <div class='box'><div class='lbl'>قطعی (طولانی/کوتاه)</div><div class='val'>{} / {}</div></div>\
          <div class='box'><div class='lbl'>فایروال</div><div class='val'>{}</div></div>\
        </div>\
        <h3>خط زمانی حضور</h3><div class='bar'>{}</div>\
        <h3>فایل‌های آپلودی</h3>{}\
        <h3>رویدادها</h3><table><thead><tr><th>زمان (ms)</th><th>نوع</th><th>فرآیند</th><th>جزئیات</th></tr></thead><tbody>{}</tbody></table>\
        </div></body></html>",
        esc_html(&row.id),
        esc_html(exam_name),
        esc_html(&row.id),
        esc_html(if row.name.is_empty() { "—" } else { &row.name }),
        esc_html(&row.status),
        detail.present_pct as u32,
        row.violations,
        row.gaps_long,
        row.gaps_short,
        esc_html(&detail.firewall),
        segs,
        uploads_html,
        rows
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
        zip.add_file(&format!("{dir}/report.html"), render_report_html(&snap.exam_name, row, &detail, &up_names).as_bytes());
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
                zip.add_file(&format!("{dir}/report.txt"), render_report_txt(&snap.exam_name, row, &detail, &up_names).as_bytes());
                zip.add_file(&format!("{dir}/report.html"), render_report_html(&snap.exam_name, row, &detail, &up_names).as_bytes());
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
        if let Some(p) = out_path.parent() {
            std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
        }
        std::fs::write(out_path, zip.finish()).map_err(|e| format!("ذخیره فایل ZIP ناموفق بود: {e}"))?;
        Ok(out_path.to_string_lossy().into_owned())
    }
}
