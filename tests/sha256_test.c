/* c2h6o/tests/sha256_test.c
 * SHA-256 实现自检：NIST/FIPS 已知向量。API 用错（长度/端序）在这里就会暴露。
 * 编译：gcc -std=c11 -Ic2h6o/driver c2h6o/tests/sha256_test.c c2h6o/driver/c2h6o_sha256.c
 */

#include <stdio.h>
#include <string.h>

#include "c2h6o_sha256.h"

static int check(const char* msg, const unsigned char* got, const char* want_hex) {
    char hex[65];
    for (int i = 0; i < 32; ++i) snprintf(hex + i * 2, 3, "%02x", got[i]);
    if (strcmp(hex, want_hex) != 0) {
        printf("FAIL %s\n  got  %s\n  want %s\n", msg, hex, want_hex);
        return 1;
    }
    printf("PASS %s %s\n", msg, hex);
    return 0;
}

int main(void) {
    unsigned char out[32];
    int fails = 0;

    c2h6o_sha256("", 0, out);
    fails += check("sha256(\"\")", out,
                   "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

    c2h6o_sha256("abc", 3, out);
    fails += check("sha256(\"abc\")", out,
                   "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    c2h6o_sha256(
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56, out);
    fails += check("sha256(56B)", out,
                   "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");

    if (fails == 0) printf("sha256_test: PASS\n");
    return fails == 0 ? 0 : 1;
}
