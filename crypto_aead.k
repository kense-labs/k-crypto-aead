namespace crypto_aead;

import std;

// RFC 8439. All words, counters and lengths are little endian.
fn load32(s: const u8[:], i: i64) -> u32 {
    var x: u32 = 0; for j in 4 { x |= (s[i + j] as u32) << (8 * j); } return x;
}
fn quarter(x: u32[:], a: i64, b: i64, c: i64, d: i64) {
    x[a] += x[b]; x[d] = rotl(x[d] ^ x[a], 16); x[c] += x[d]; x[b] = rotl(x[b] ^ x[c], 12);
    x[a] += x[b]; x[d] = rotl(x[d] ^ x[a], 8); x[c] += x[d]; x[b] = rotl(x[b] ^ x[c], 7);
}
fn stream(key: const u8[:], nonce: const u8[:], counter: u32) -> u8[64] {
    var init: u32[16] = [0; 16];
    for j in 4 { init[j] = load32("expand 32-byte k", 4 * j); }
    for j in 8 { init[4 + j] = load32(key, 4 * j); } init[12] = counter;
    for j in 3 { init[j + 13] = load32(nonce, 4 * j); }
    var x = init;
    for r in 10 {
        for i in 4 { quarter(x, i, i + 4, i + 8, i + 12); }
        for i in 4 { quarter(x, i, 4 + (i + 1) % 4, 8 + (i + 2) % 4, 12 + (i + 3) % 4); }
    }
    var out: u8[64] = [0; 64];
    for i in 16 { let word = x[i] + init[i]; for j in 4 { out[4 * i + j] = (word >> (8 * j)) as! u8; } }
    return out;
}
fn xor_text(key: const u8[:], nonce: const u8[:], s: const u8[:], out: u8[>..]&) {
    for j in (s.len + 63) / 64 { let mask = stream(key, nonce, (j + 1) as u32);
        for k in min(64, s.len - 64 * j) { out.push(s[64 * j + k] ^ mask[k]); } }
}
// Thirteen radix-1024 limbs. Reduce the high terms with 2^130 = 5 mod p.
fn limbs(bytes: const u8[:]) -> i64[13] {
    var a: i64[13] = [0; 13];
    for j in 128 { a[j / 10] |= (((bytes[j / 8] as i64) >> (j % 8)) & 1) << (j % 10); }
    return a;
}
fn normalize(a: i64[:]) {
    for pass in 3 { for j in 12 { a[j + 1] += a[j] / 1024; a[j] %= 1024; }
        a[0] += 5 * (a[12] / 1024); a[12] %= 1024; }
}
fn absorb(h: i64[:], r: const i64[:], s: const u8[:]) {
    for chunk in (s.len + 15) / 16 {
        var b: u8[16] = [0; 16]; for j in min(16, s.len - chunk * 16) { b[j] = s[chunk * 16 + j]; }
        let m = limbs(b); for j in 13 { h[j] += m[j]; } h[12] += 256;
        var v: i64[13] = [0; 13];
        for i in 13 { for j in 13 { let k = i + j; v[k % 13] += h[i] * r[j] * (if k >= 13 { 5 } else { 1 }); } }
        normalize(v); for i in 13 { h[i] = v[i]; }
    }
}
fn mac(key: const u8[:], nonce: const u8[:], aad: const u8[:], ct: const u8[:]) -> u8[16] {
    var one = stream(key, nonce, 0); for i in 4 { one[4 * i + 3] &= 15; } for i in 1..4 { one[4 * i] &= 252; }
    let r = limbs(one); var h: i64[13] = [0; 13]; absorb(h, r, aad); absorb(h, r, ct);
    var lengths: u8[16] = [0; 16]; for i in 8 { lengths[i] = (aad.len >> (8 * i)) as! u8; lengths[i + 8] = (ct.len >> (8 * i)) as! u8; }
    absorb(h, r, lengths);
    var plus = h; plus[0] += 5; for j in 12 { plus[j + 1] += plus[j] / 1024; plus[j] %= 1024; }
    if plus[12] >= 1024 { h = plus; }
    var out: u8[16] = [0; 16]; var carry = 0;
    for i in 16 { var v = carry + one[16 + i]; for j in 8 { let k = 8 * i + j; v += ((h[k / 10] >> (k % 10)) & 1) << j; }
        out[i] = v as! u8; carry = v / 256; }
    return out;
}
fn aead_diagnostic(k: const u8[:], n: const u8[:], len: i64) -> const u8[:] {
    if k.len != 32 || n.len != 12 || len < 0 || len > 274877906880 { return "invalid length"; } return "";
}
fn seal_message(k: const u8[:], n: const u8[:], aad: const u8[:], msg: const u8[:], out: u8[>..]&) -> bool {
    if aead_diagnostic(k, n, msg.len).len > 0 { return false; }
    var ct: u8[>..] = []; xor_text(k, n, msg, ct); let tag = mac(k, n, aad, ct); out.append(ct); out.append(tag); return true;
}
fn open_message(k: const u8[:], n: const u8[:], aad: const u8[:], msg: const u8[:], out: u8[>..]&) -> bool {
    let size = msg.len - 16; if aead_diagnostic(k, n, size).len > 0 { return false; }
    let tag = mac(k, n, aad, msg[..size]); var diff: u8 = 0; for i in 16 { diff |= tag[i] ^ msg[size + i]; }
    if diff != 0 { return false; }
    xor_text(k, n, msg[..size], out); return true;
}
