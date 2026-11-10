//! Application secret, assembled at runtime from several fragments that live in
//! different places and are masked differently. This is only a deterrent: a
//! determined person with a debugger can recover it. Real protection of the
//! TA side comes from asymmetric signatures (see `crypto::Signed`), never from
//! this value. Rotate the fragments for every semester/release.

use sha2::{Digest, Sha256};

// Fragment A: XOR-masked with a rolling counter.
const A: [u8; 16] = [
    0x9e, 0x31, 0xc7, 0x52, 0x0b, 0xa8, 0x6d, 0xf4, 0x13, 0x7a, 0xe0, 0x45, 0xb9, 0x2c, 0x88, 0x61,
];

mod frag_b {
    // Fragment B: stored reversed.
    pub(super) const B_REV: [u8; 16] = [
        0x4f, 0xd2, 0x19, 0x83, 0xaa, 0x07, 0x6e, 0xc1, 0x38, 0xf5, 0x92, 0x5b, 0x0d, 0xe6, 0x74, 0x2a,
    ];
    pub(super) fn get() -> [u8; 16] {
        let mut b = B_REV;
        b.reverse();
        b
    }
}

mod frag_c {
    // Fragment C: stored as nibble-swapped bytes.
    const C_SW: [u8; 16] = [
        0x1d, 0xb7, 0x46, 0xe9, 0x30, 0x8c, 0xa5, 0x72, 0xf1, 0x0e, 0x6b, 0xd4, 0x95, 0x2a, 0xc3, 0x58,
    ];
    pub(super) fn get() -> [u8; 16] {
        let mut c = [0u8; 16];
        for (i, v) in C_SW.iter().enumerate() {
            c[i] = v.rotate_left(4);
        }
        c
    }
}

fn frag_a() -> [u8; 16] {
    let mut a = [0u8; 16];
    for (i, v) in A.iter().enumerate() {
        a[i] = v ^ (i as u8).wrapping_mul(37).wrapping_add(11);
    }
    a
}

fn frag_d() -> [u8; 16] {
    // Fragment D: computed, not stored.
    let mut d = [0u8; 16];
    let mut x: u32 = 0x5eed_c0de;
    for v in d.iter_mut() {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *v = (x >> 24) as u8;
    }
    d
}

pub(crate) fn app_secret() -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"plcguard/secret/v1");
    h.update(frag_c::get());
    h.update(frag_a());
    h.update(frag_d());
    h.update(frag_b::get());
    h.finalize().into()
}
