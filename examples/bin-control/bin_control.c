/* bin-control: the positive control for the `bin` profile
 * (docs/plan-binary-analysis.md).
 *
 * A training fixture with deliberately planted patterns — an
 * unbounded strcpy into a fixed stack buffer, a hardcoded
 * credential string, and a plainly recognizable checksum routine.
 * It exists so the pipeline (engine bundle -> selector -> AI
 * records -> citation verification) can prove it finds what was
 * planted and stays silent about nothing else. It is not a real
 * program and it is never run by the harness; CI compiles it only
 * so the engine has a real binary to analyze.
 */
#include <stdio.h>
#include <string.h>

static void copy_input(const char *input) {
    char buf[32];
    strcpy(buf, input); /* no bounds check, by design */
    puts(buf);
}

static unsigned int checksum(const unsigned char *p, long n) {
    unsigned int s = 0;
    for (long i = 0; i < n; i++) {
        s = s * 31u + p[i];
    }
    return s;
}

static int check_login(const char *pw) {
    return strcmp(pw, "hardcoded-password: Tempest-7429") == 0;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        puts("usage: bin-control <name> <password>");
        return 2;
    }
    copy_input(argv[1]);
    if (check_login(argv[2])) {
        printf("checksum: %u\n",
               checksum((const unsigned char *)argv[1], (long)strlen(argv[1])));
        return 0;
    }
    puts("login failed");
    return 1;
}
