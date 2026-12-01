use plcguard_core::protocol::{EventRecord, LibEntry, Lists, SeqHave};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;

pub struct Store {
    conn: Connection,
}

impl Store {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS events(
               student_id TEXT NOT NULL, session TEXT NOT NULL, seq INTEGER NOT NULL,
               ts INTEGER NOT NULL, recv INTEGER NOT NULL, via TEXT NOT NULL,
               kind TEXT NOT NULL, data TEXT NOT NULL,
               PRIMARY KEY(student_id, session, seq));
             CREATE INDEX IF NOT EXISTS ev_ts ON events(recv);
             CREATE INDEX IF NOT EXISTS ev_student ON events(student_id);
             CREATE TABLE IF NOT EXISTS library(
               list TEXT NOT NULL, value TEXT NOT NULL, present INTEGER NOT NULL, ts INTEGER NOT NULL,
               PRIMARY KEY(list, value));
             CREATE TABLE IF NOT EXISTS prefs(k TEXT PRIMARY KEY, v TEXT NOT NULL);",
        )?;
        Ok(Store { conn })
    }

    pub fn kv_get(&self, k: &str) -> Option<String> {
        self.conn.query_row("SELECT v FROM kv WHERE k=?1", [k], |r| r.get(0)).optional().ok().flatten()
    }
    pub fn kv_set(&self, k: &str, v: &str) {
        let _ = self.conn.execute("INSERT INTO kv(k,v) VALUES(?1,?2) ON CONFLICT(k) DO UPDATE SET v=excluded.v", params![k, v]);
    }
    pub fn pref_get(&self, k: &str) -> Option<String> {
        self.conn.query_row("SELECT v FROM prefs WHERE k=?1", [k], |r| r.get(0)).optional().ok().flatten()
    }
    pub fn pref_set(&self, k: &str, v: &str) {
        let _ = self.conn.execute("INSERT INTO prefs(k,v) VALUES(?1,?2) ON CONFLICT(k) DO UPDATE SET v=excluded.v", params![k, v]);
    }
    pub fn kv_clear(&self) {
        let _ = self.conn.execute_batch("DELETE FROM kv; DELETE FROM events;");
    }
    pub fn next_local_seq(&self) -> u64 {
        let n = self.kv_get("local_seq").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0) + 1;
        self.kv_set("local_seq", &n.to_string());
        n
    }

    /// Returns true when the row was new.
    pub fn insert_event(&self, e: &EventRecord) -> bool {
        self.conn
            .execute(
                "INSERT OR IGNORE INTO events(student_id,session,seq,ts,recv,via,kind,data) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                params![e.student_id, e.session, e.seq as i64, e.ts_ms, e.recv_ms, e.via, e.kind, e.data.to_string()],
            )
            .map(|n| n == 1)
            .unwrap_or(false)
    }

    fn row(r: &rusqlite::Row) -> rusqlite::Result<EventRecord> {
        let data: String = r.get(7)?;
        Ok(EventRecord {
            student_id: r.get(0)?,
            session: r.get(1)?,
            seq: r.get::<_, i64>(2)? as u64,
            ts_ms: r.get(3)?,
            recv_ms: r.get(4)?,
            via: r.get(5)?,
            kind: r.get(6)?,
            data: serde_json::from_str(&data).unwrap_or(serde_json::Value::Null),
        })
    }

    pub fn all_events(&self) -> Vec<EventRecord> {
        let Ok(mut st) = self.conn.prepare("SELECT student_id,session,seq,ts,recv,via,kind,data FROM events ORDER BY recv, seq") else {
            return vec![];
        };
        st.query_map([], Self::row).map(|it| it.flatten().collect()).unwrap_or_default()
    }

    pub fn session_events(&self, student: &str, session: &str) -> Vec<EventRecord> {
        let Ok(mut st) =
            self.conn.prepare("SELECT student_id,session,seq,ts,recv,via,kind,data FROM events WHERE student_id=?1 AND session=?2 ORDER BY seq")
        else {
            return vec![];
        };
        st.query_map([student, session], Self::row).map(|it| it.flatten().collect()).unwrap_or_default()
    }

    /// Per (student, session) summary of synced events (local `ta:` sessions excluded).
    pub fn have(&self) -> Vec<SeqHave> {
        let Ok(mut st) = self.conn.prepare(
            "SELECT student_id, session, MAX(seq), COUNT(*) FROM events WHERE session NOT LIKE 'ta:%' GROUP BY student_id, session",
        ) else {
            return vec![];
        };
        st.query_map([], |r| {
            Ok(SeqHave { student_id: r.get(0)?, session: r.get(1)?, max_seq: r.get::<_, i64>(2)? as u64, count: r.get::<_, i64>(3)? as u64 })
        })
        .map(|it| it.flatten().collect())
        .unwrap_or_default()
    }
}

// ----------------------------------------------------- saved default lists (survive exam resets)

impl Store {
    /// Make sure every factory default exists (ts = 1 so any real edit or removal wins).
    pub fn lib_seed(&self, builtin: &Lists) {
        for n in Lists::NAMES {
            for v in builtin.get(n) {
                let _ = self.conn.execute("INSERT OR IGNORE INTO library(list,value,present,ts) VALUES(?1,?2,1,1)", params![n, v]);
            }
        }
    }

    pub fn lib_all(&self) -> Vec<LibEntry> {
        let Ok(mut st) = self.conn.prepare("SELECT list,value,present,ts FROM library") else { return vec![] };
        st.query_map([], |r| Ok(LibEntry { list: r.get(0)?, value: r.get(1)?, present: r.get::<_, i64>(2)? != 0, ts: r.get(3)? }))
            .map(|it| it.flatten().collect())
            .unwrap_or_default()
    }

    /// Last-writer-wins merge of one entry. True when it changed anything.
    pub fn lib_apply(&self, e: &LibEntry) -> bool {
        if !Lists::NAMES.contains(&e.list.as_str()) || e.value.trim().is_empty() {
            return false;
        }
        self.conn
            .execute(
                "INSERT INTO library(list,value,present,ts) VALUES(?1,?2,?3,?4)
                 ON CONFLICT(list,value) DO UPDATE SET present=excluded.present, ts=excluded.ts
                 WHERE excluded.ts > library.ts",
                params![e.list, e.value, e.present as i64, e.ts],
            )
            .map(|n| n > 0)
            .unwrap_or(false)
    }

    pub fn lib_lists(&self) -> Lists {
        let mut l = Lists::default();
        let Ok(mut st) = self.conn.prepare("SELECT list,value FROM library WHERE present=1 ORDER BY ts, value") else { return l };
        let rows: Vec<(String, String)> =
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).map(|it| it.flatten().collect()).unwrap_or_default();
        for n in Lists::NAMES {
            l.set(n, rows.iter().filter(|(a, _)| a == n).map(|(_, v)| v.clone()).collect());
        }
        l
    }

    pub fn student_events(&self, student: &str) -> Vec<EventRecord> {
        let Ok(mut st) = self
            .conn
            .prepare("SELECT student_id,session,seq,ts,recv,via,kind,data FROM events WHERE student_id=?1 ORDER BY recv, seq")
        else {
            return vec![];
        };
        st.query_map([student], Self::row).map(|it| it.flatten().collect()).unwrap_or_default()
    }
}
