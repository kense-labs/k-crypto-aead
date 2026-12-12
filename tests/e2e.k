import std;
import crypto_aead from "..";

fn main() {
    let k: u8[32] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31]; let n: u8[12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
    { let plain = ""; let want: u8[16] = [138, 53, 45, 156, 172, 59, 124, 233, 6, 57, 197, 57, 111, 214, 49, 13];
        var out:   u8[>..] = []; assert(crypto_aead::seal_message(k, n, "header", plain, out) && out[..] == want[..]);
        var clear: u8[>..] = []; assert(!crypto_aead::open_message(k, n, "bad", out, clear) && clear.len == 0);
        assert(crypto_aead::open_message(k, n, "header", out, clear) && clear[..] == plain); }
    { let plain = "x"; let want: u8[17] = [241, 149, 155, 26, 64, 115, 61, 9, 222, 136, 249, 233, 223, 160, 215, 150, 150];
        var out:   u8[>..] = []; assert(crypto_aead::seal_message(k, n, "header", plain, out) && out[..] == want[..]);
        var clear: u8[>..] = []; assert(!crypto_aead::open_message(k, n, "bad", out, clear) && clear.len == 0);
        assert(crypto_aead::open_message(k, n, "header", out, clear) && clear[..] == plain); }
    { let plain = "xxxxxxxxxxxxxxx"; let want: u8[31] = [241, 131, 112, 120, 81, 111, 221, 56, 207, 251, 71, 139, 224, 101, 118, 196, 128, 133, 206, 217, 226, 105, 177, 177, 225, 42, 186, 64, 216, 103, 44];
        var out:   u8[>..] = []; assert(crypto_aead::seal_message(k, n, "header", plain, out) && out[..] == want[..]);
        var clear: u8[>..] = []; assert(!crypto_aead::open_message(k, n, "bad", out, clear) && clear.len == 0);
        assert(crypto_aead::open_message(k, n, "header", out, clear) && clear[..] == plain); }
    { let plain = "xxxxxxxxxxxxxxxx"; let want: u8[32] = [241, 131, 112, 120, 81, 111, 221, 56, 207, 251, 71, 139, 224, 101, 118, 27, 236, 98, 58, 152, 203, 99, 95, 180, 42, 50, 245, 158, 160, 23, 82, 153];
        var out:   u8[>..] = []; assert(crypto_aead::seal_message(k, n, "header", plain, out) && out[..] == want[..]);
        var clear: u8[>..] = []; assert(!crypto_aead::open_message(k, n, "bad", out, clear) && clear.len == 0);
        assert(crypto_aead::open_message(k, n, "header", out, clear) && clear[..] == plain); }
    { let plain = "xxxxxxxxxxxxxxxxx"; let want: u8[33] = [241, 131, 112, 120, 81, 111, 221, 56, 207, 251, 71, 139, 224, 101, 118, 27, 177, 127, 113, 81, 22, 123, 88, 247, 246, 21, 247, 235, 37, 118, 174, 227, 185];
        var out:   u8[>..] = []; assert(crypto_aead::seal_message(k, n, "header", plain, out) && out[..] == want[..]);
        var clear: u8[>..] = []; assert(!crypto_aead::open_message(k, n, "bad", out, clear) && clear.len == 0);
        assert(crypto_aead::open_message(k, n, "header", out, clear) && clear[..] == plain); }
    { let plain = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"; let want: u8[79] = [241, 131, 112, 120, 81, 111, 221, 56, 207, 251, 71, 139, 224, 101, 118, 27, 177, 8, 202, 159, 41, 12, 213, 193, 158, 239, 87, 189, 13, 184, 222, 68, 148, 248, 84, 139, 158, 102, 201, 224, 79, 74, 14, 160, 29, 236, 247, 91, 6, 252, 209, 12, 133, 80, 192, 227, 106, 192, 161, 127, 232, 55, 230, 169, 153, 13, 194, 158, 200, 142, 0, 184, 124, 92, 127, 166, 224, 204, 164];
        var out:   u8[>..] = []; assert(crypto_aead::seal_message(k, n, "header", plain, out) && out[..] == want[..]);
        var clear: u8[>..] = []; assert(!crypto_aead::open_message(k, n, "bad", out, clear) && clear.len == 0);
        assert(crypto_aead::open_message(k, n, "header", out, clear) && clear[..] == plain); }
    { let plain = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"; let want: u8[80] = [241, 131, 112, 120, 81, 111, 221, 56, 207, 251, 71, 139, 224, 101, 118, 27, 177, 8, 202, 159, 41, 12, 213, 193, 158, 239, 87, 189, 13, 184, 222, 68, 148, 248, 84, 139, 158, 102, 201, 224, 79, 74, 14, 160, 29, 236, 247, 91, 6, 252, 209, 12, 133, 80, 192, 227, 106, 192, 161, 127, 232, 55, 230, 174, 228, 34, 205, 124, 133, 218, 131, 145, 51, 71, 168, 83, 137, 213, 144, 54];
        var out:   u8[>..] = []; assert(crypto_aead::seal_message(k, n, "header", plain, out) && out[..] == want[..]);
        var clear: u8[>..] = []; assert(!crypto_aead::open_message(k, n, "bad", out, clear) && clear.len == 0);
        assert(crypto_aead::open_message(k, n, "header", out, clear) && clear[..] == plain); }
    { let plain = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"; let want: u8[81] = [241, 131, 112, 120, 81, 111, 221, 56, 207, 251, 71, 139, 224, 101, 118, 27, 177, 8, 202, 159, 41, 12, 213, 193, 158, 239, 87, 189, 13, 184, 222, 68, 148, 248, 84, 139, 158, 102, 201, 224, 79, 74, 14, 160, 29, 236, 247, 91, 6, 252, 209, 12, 133, 80, 192, 227, 106, 192, 161, 127, 232, 55, 230, 174, 1, 206, 172, 252, 107, 217, 130, 185, 187, 117, 98, 124, 29, 20, 163, 39, 207];
        var out:   u8[>..] = []; assert(crypto_aead::seal_message(k, n, "header", plain, out) && out[..] == want[..]);
        var clear: u8[>..] = []; assert(!crypto_aead::open_message(k, n, "bad", out, clear) && clear.len == 0);
        assert(crypto_aead::open_message(k, n, "header", out, clear) && clear[..] == plain); }
    { let plain = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"; let want: u8[145] = [241, 131, 112, 120, 81, 111, 221, 56, 207, 251, 71, 139, 224, 101, 118, 27, 177, 8, 202, 159, 41, 12, 213, 193, 158, 239, 87, 189, 13, 184, 222, 68, 148, 248, 84, 139, 158, 102, 201, 224, 79, 74, 14, 160, 29, 236, 247, 91, 6, 252, 209, 12, 133, 80, 192, 227, 106, 192, 161, 127, 232, 55, 230, 174, 1, 0, 196, 181, 157, 108, 84, 145, 188, 110, 53, 196, 96, 4, 164, 137, 162, 166, 63, 74, 23, 18, 136, 70, 118, 47, 136, 118, 160, 5, 122, 199, 53, 166, 20, 139, 143, 161, 95, 140, 201, 35, 139, 207, 218, 233, 207, 248, 145, 23, 46, 64, 241, 37, 56, 128, 55, 21, 76, 167, 1, 71, 199, 62, 217, 56, 155, 246, 81, 3, 190, 212, 106, 11, 235, 6, 230, 112, 99, 5, 7];
        var out:   u8[>..] = []; assert(crypto_aead::seal_message(k, n, "header", plain, out) && out[..] == want[..]);
        var clear: u8[>..] = []; assert(!crypto_aead::open_message(k, n, "bad", out, clear) && clear.len == 0);
        assert(crypto_aead::open_message(k, n, "header", out, clear) && clear[..] == plain); }
    print("E2E OK");
}
