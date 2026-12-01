//! Pure-Rust ZIP archive, HTML/TXT report, and PNG timeline generator for TA exports.
//! Zero external crates required (stays compatible with `--locked` builds).

use crate::{StudentDetail, StudentRow, TaEngine};
use std::collections::HashSet;
use std::path::Path;

// ------------------------------------------------------------------ CRC-32 & Adler-32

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

fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let (mut a, mut b) = (1u32, 0u32);
    for &x in data {
        a = (a + x as u32) % MOD;
        b = (b + a) % MOD;
    }
    (b << 16) | a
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

// ------------------------------------------------------------------ Pure-Rust PNG timeline renderer

fn png_chunk(kind: &[u8; 4], data: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc_in = Vec::with_capacity(4 + data.len());
    crc_in.extend_from_slice(kind);
    crc_in.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_in).to_be_bytes());
}

fn encode_png_rgb(w: u32, h: u32, rgb: &[u8]) -> Vec<u8> {
    let mut raw = Vec::with_capacity((h * (1 + w * 3)) as usize);
    let stride = (w * 3) as usize;
    for y in 0..h as usize {
        raw.push(0); // filter: None
        raw.extend_from_slice(&rgb[y * stride..(y + 1) * stride]);
    }
    // Uncompressed (stored) zlib stream
    let mut zlib = Vec::with_capacity(raw.len() + (raw.len() / 65535 + 1) * 5 + 6);
    zlib.push(0x78);
    zlib.push(0x01);
    let mut pos = 0usize;
    while pos < raw.len() {
        let end = (pos + 65535).min(raw.len());
        let is_last = end == raw.len();
        let len = (end - pos) as u16;
        zlib.push(if is_last { 1 } else { 0 });
        zlib.extend_from_slice(&len.to_le_bytes());
        zlib.extend_from_slice(&(!len).to_le_bytes());
        zlib.extend_from_slice(&raw[pos..end]);
        pos = end;
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = Vec::new();
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(2); // RGB
    ihdr.push(0);
    ihdr.push(0);
    ihdr.push(0);
    png_chunk(b"IHDR", &ihdr, &mut png);
    png_chunk(b"IDAT", &zlib, &mut png);
    png_chunk(b"IEND", &[], &mut png);
    png
}

fn fill_rect(rgb: &mut [u8], w: u32, h: u32, x0: u32, y0: u32, rw: u32, rh: u32, col: [u8; 3]) {
    let x1 = (x0 + rw).min(w);
    let y1 = (y0 + rh).min(h);
    for y in y0..y1 {
        for x in x0..x1 {
            let idx = ((y * w + x) * 3) as usize;
            rgb[idx..idx + 3].copy_from_slice(&col);
        }
    }
}

/// Minimal 5x7 ASCII glyph bitmap for rendering crisp labels inside `report.png`.
fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch.to_ascii_uppercase() {
        '0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        '2' => [0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F],
        '3' => [0x1F, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0E],
        '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        '5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        '6' => [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
        'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        ':' => [0x00, 0x04, 0x04, 0x00, 0x04, 0x04, 0x00],
        '%' => [0x18, 0x19, 0x02, 0x04, 0x08, 0x13, 0x03],
        '/' => [0x01, 0x01, 0x02, 0x04, 0x08, 0x10, 0x10],
        '-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        '|' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        _ => [0; 7],
    }
}

fn draw_text(rgb: &mut [u8], w: u32, h: u32, mut x: u32, y: u32, scale: u32, text: &str, col: [u8; 3]) {
    for ch in text.chars() {
        let g = glyph_5x7(ch);
        for (ry, row) in g.iter().enumerate() {
            for rx in 0..5 {
                if (row >> (4 - rx)) & 1 == 1 {
                    fill_rect(rgb, w, h, x + rx * scale, y + ry as u32 * scale, scale, scale, col);
                }
            }
        }
        x += 6 * scale;
    }
}

fn render_report_png(row: &StudentRow, detail: &StudentDetail) -> Vec<u8> {
    let (w, h) = (840u32, 180u32);
    let mut rgb = vec![24u8; (w * h * 3) as usize]; // dark slate background
    fill_rect(&mut rgb, w, h, 0, 0, w, h, [18, 22, 30]);
    fill_rect(&mut rgb, w, h, 0, 0, w, 6, if row.violations > 0 { [220, 53, 69] } else if detail.present_pct >= 90.0 { [34, 197, 94] } else { [245, 158, 11] });

    let line1 = format!("PLCGUARD REPORT  |  SID: {}  |  STATUS: {}", row.id, row.status.to_uppercase());
    draw_text(&mut rgb, w, h, 24, 24, 2, &line1, [241, 245, 249]);

    let line2 = format!(
        "PRESENCE: {}%  |  VIOLATIONS: {}  |  GAPS: {}/{}  |  FW: {}",
        detail.present_pct as u32,
        row.violations,
        row.gaps_long,
        row.gaps_short,
        detail.firewall.to_uppercase()
    );
    draw_text(&mut rgb, w, h, 24, 54, 2, &line2, [148, 163, 184]);

    // Presence timeline bar
    let (bx, by, bw, bh) = (24u32, 92u32, w - 48, 44u32);
    fill_rect(&mut rgb, w, h, bx, by, bw, bh, [45, 55, 72]); // absence background
    let total = (detail.to_ms - detail.from_ms).max(1) as f64;
    for &(s, e) in &detail.present {
        let sx = (((s - detail.from_ms).max(0) as f64 / total) * bw as f64) as u32;
        let ex = (((e - detail.from_ms).max(0) as f64 / total) * bw as f64).ceil() as u32;
        if ex > sx {
            fill_rect(&mut rgb, w, h, bx + sx, by, (ex - sx).min(bw - sx), bh, [34, 197, 94]);
        }
    }
    // Red markers for violations / overlays / closing
    for ev in &detail.events {
        if matches!(ev.kind.as_str(), "violation" | "overlay" | "app_closing") {
            let ex = (((ev.ts_ms - detail.from_ms).max(0) as f64 / total) * bw as f64) as u32;
            fill_rect(&mut rgb, w, h, bx + ex.min(bw.saturating_sub(3)), by.saturating_sub(4), 3, bh + 8, [239, 68, 68]);
        }
    }

    draw_text(&mut rgb, w, h, 24, 152, 1, "GREEN: PRESENT   |   GRAY: ABSENT   |   RED MARKER: VIOLATION / OVERLAY / CLOSE", [148, 163, 184]);
    encode_png_rgb(w, h, &rgb)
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
        <style>body{{font-family:Tahoma,sans-serif;background:#0f172a;color:#e2e8f0;margin:24px}}\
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
    /// Full ZIP export: per-student `<SID>-<NAME>/` with `report.txt`, `report.html`, `report.png`,
    /// `events.csv`, `offline-log.csv` (if any), AND decrypted uploads inside `<SID>-<NAME>/Uploads/`.
    pub fn export_all_data_zip(&self, out_path: &Path) -> Result<String, String> {
        self.build_export_zip(out_path, true, true)
    }

    /// Reports-only ZIP export: per-student `<SID>-<NAME>/` with `report.txt`, `report.html`,
    /// `report.png`, `events.csv`, `offline-log.csv` (no uploaded files).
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
                zip.add_file(&format!("{dir}/report.png"), &render_report_png(row, &detail));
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
