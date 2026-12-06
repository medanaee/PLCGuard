pub mod crypto;
pub mod protocol;
mod secret;
pub mod shell_open;
pub mod wire;

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::crypto::*;
    use super::protocol::*;

    fn cert_for(root: &Identity, ta: &Identity, exam: &str) -> Signed {
        Signed::new(root, CTX_CERT, &Cert { ta_id: "ta1".into(), name: "TA 1".into(), pubkey: ta.pubkey(), exam_id: exam.into() })
    }

    #[test]
    fn student_ids() {
        assert!(valid_student_id("810101234"));
        assert!(!valid_student_id("820101234"));
        assert!(!valid_student_id("81010123"));
        assert!(!valid_student_id("81010123a"));
    }

    #[test]
    fn room_code_matches_root_only() {
        let a = Identity::generate();
        let b = Identity::generate();
        let code = room_code(&a.pubkey());
        assert!(room_matches(&code.to_lowercase().replace('-', " "), &a.pubkey()));
        assert!(!room_matches(&code, &b.pubkey()));
    }

    #[test]
    fn envelope_roundtrip_and_tamper() {
        let code = "ABCD-EFGH-JKLM";
        let key = student_key(code, "810101234");
        let sess = Identity::generate();
        let msg = StudentMsg::Heartbeat { connections: 3 };
        let env = Envelope::build(&key, &sess, "810101234", "s1", 7, 1000, &msg, true);
        env.check_sig(&sess.pubkey()).unwrap();
        assert!(matches!(env.decrypt(&key).unwrap(), StudentMsg::Heartbeat { connections: 3 }));
        // another student's key cannot read it
        assert!(env.decrypt(&student_key(code, "810101235")).is_err());
        // header tampering (seq replay with new number) is rejected
        let mut t = env.clone();
        t.seq = 8;
        assert!(t.decrypt(&key).is_err());
        assert!(t.check_sig(&sess.pubkey()).is_err());
    }

    #[test]
    fn student_cannot_impersonate_ta() {
        let root = Identity::generate();
        let ta = Identity::generate();
        let cert = cert_for(&root, &ta, "e1");
        let payload = TaPayload::ClearOverlay { cmd_id: "c".into(), student_id: None, ts_ms: 1 };

        // legitimate TA
        let ok = Authored::by_ta(&ta, &cert, &payload);
        assert!(ok.open(&root.pubkey(), Some("e1")).is_ok());

        // student with their own key and a self-made cert
        let evil = Identity::generate();
        let fake_cert = cert_for(&evil, &evil, "e1");
        let forged = Authored::by_ta(&evil, &fake_cert, &payload);
        assert!(forged.open(&root.pubkey(), Some("e1")).is_err());

        // student replays a real cert but signs with own key
        let forged2 = Authored::by_ta(&evil, &cert, &payload);
        assert!(forged2.open(&root.pubkey(), Some("e1")).is_err());

        // a non-central TA cannot publish exam state
        let st = TaPayload::State { version: 9, phase: Phase::Ended, start_ms: None, end_ms: None, paused_ms: 0, pause_start_ms: None, paused_intervals: vec![] };
        assert!(Authored::by_ta(&ta, &cert, &st).open(&root.pubkey(), Some("e1")).is_err());
        assert!(Authored::by_root(&root, &st).open(&root.pubkey(), Some("e1")).is_ok());
    }

    #[tokio::test]
    async fn frame_roundtrip() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        super::wire::write_frame(&mut a, &Frame::JoinPending).await.unwrap();
        let f: Frame = super::wire::read_frame(&mut b).await.unwrap();
        assert!(matches!(f, Frame::JoinPending));
    }
}

#[cfg(test)]
mod room_prefix_tests {
    use super::crypto::*;

    #[test]
    fn custom_prefix_is_bound_to_the_key() {
        let id = Identity::generate_with_room_prefix("PL2").unwrap();
        let code = room_code(&id.pubkey());
        assert!(code.starts_with("PL2"), "{code}");
        assert!(room_matches(&code, &id.pubkey()));
        assert!(Identity::generate_with_room_prefix("PLC99").is_err());
        assert!(Identity::generate_with_room_prefix("P9").is_err());
    }
}
