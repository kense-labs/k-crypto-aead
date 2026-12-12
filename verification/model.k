import std;
import crypto_aead from "..";

fn law(index: i64, expected: bool, actual: bool, post: bool) {
    print(index, " ", if expected { 1 } else { 0 }, " ", if actual { 1 } else { 0 }, " ", if post { 1 } else { 0 });
}
fn main() {
    let k:      u8[32] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31]; let n: u8[12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
    let sample: u8[19] = [232, 153, 107, 142, 246, 139, 92, 226, 100, 71, 89, 169, 28, 134, 189, 118, 213, 108, 42];
    for i in 153 { var msg = sample; if i > 0 { let j = i - 1; msg[j / 8] ^= (1 << (j % 8)) as u8; }
        var clear = str("="); let ok = crypto_aead::open_message(k, n, "aa", msg, clear);
        law(i, i == 0, ok, if ok { clear[..] == "=abc" } else { clear[..] == "=" }); }
}
