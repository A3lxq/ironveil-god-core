/*
 * ironcored -- Ironveil Systems "Core" protocol relay daemon, v1.
 * The deepest, most dangerous system in the Ironveil estate: the
 * backbone relay that every field-radio network ultimately phones
 * home to, carrying privileged diagnostic and firmware-maintenance
 * commands. Rolled in-house, same as everything else in this audit.
 *
 * The crypto team's design doc (straight from the file Wren pulled
 * for this, the final engagement box): "We authenticate every
 * privileged command with a signature so a unit can confirm the
 * command really came from an authorized console: sig = SHA-256(
 * secret || command). SHA-256 is a cryptographically secure hash.
 * Nobody can forge a valid signature without the secret." That
 * sentence is half right. SHA-256 is cryptographically secure. It is
 * also, notoriously, NOT a MAC when used this way -- concatenating a
 * secret in front of attacker-controlled data and hashing the result
 * is exactly the textbook construction that a length-extension attack
 * breaks, because Merkle-Damgard hashes like SHA-256 (and MD5) expose
 * their entire internal chaining state as the output digest. Anyone
 * who has ONE valid (message, signature) pair -- no secret required --
 * can compute a new, equally valid signature for
 * message || glue_padding || anything_they_want, without ever
 * learning the secret. That is not a weakness in SHA-256. It is a
 * known, two-decade-old misuse of it (see: Flickr's API signature
 * forgery, 2009). The textbook fix is HMAC, which this daemon's
 * design doc describes elsewhere -- and never actually uses here.
 *
 * verify-on-the-wire scheme implemented below, byte for byte:
 *     sig = SHA256(CORE_SECRET || message)      (full 32-byte digest,
 *                                                 64 lowercase hex chars)
 * CORE_SECRET is a random, fixed-length (CORE_SECRET_LEN bytes) value
 * generated once at daemon startup and never written anywhere this
 * attack can read it. Its LENGTH -- not its value -- is disclosed by
 * a leftover pre-audit debug build tag (see DEBUG_BUILD_TAG below),
 * which is also exactly how real length-extension CTF challenges and
 * more than one real-world disclosure have gone: the padding scheme
 * for a Merkle-Damgard hash needs the secret's length, not its value,
 * and plenty of real deployments leak that length by accident (fixed-
 * width key fields, config dumps, error messages). Disclosing it here
 * is a deliberate, disclosed CTF-reliability choice (see README) so
 * this box tests the length-extension attack itself rather than a
 * brute-force-the-key-length side quest.
 *
 * The attack chain this binary is built for:
 *   1. RE: `strings`/objdump confirm the scheme is raw SHA-256
 *      concatenation, NOT HMAC, and recover CORE_SECRET_LEN.
 *   2. STATUS leaks one legitimate (message, signature) pair --
 *      modeling a signed heartbeat Wren's traffic capture already
 *      observed on the wire during the audit.
 *   3. A real length-extension attack (hand-rolled SHA-256 internal-
 *      state resumption, or a library) forges a valid signature for
 *      message || glue_padding || "CORE-SELFTEST", then for
 *      message || glue_padding || "DEBUG-UNLOCK" -- WITHOUT the
 *      secret ever being read, guessed, or brute-forced.
 *   4. DEBUG-UNLOCK's forged signature flips on a per-connection debug
 *      command, DEBUG-DUMP, that a production build should never have
 *      shipped reachable at all.
 *   5. DEBUG-DUMP copies an attacker-supplied, attacker-LENGTH buffer
 *      into a fixed 64-byte stack array with NO bounds check (a plain
 *      byte-copy loop -- the same bug class as an unbounded strcpy, or
 *      a fixed-size `read()` into a stack array with no size check).
 *      That is a real, unmodified stack buffer overflow: it smashes
 *      the saved frame pointer and return address. The deployed build
 *      disables only the stack canary (-fno-stack-protector) and PIE
 *      (-no-pie) -- see README for exactly why, and why ASLR itself
 *      does not need to be (and was not) disabled for this particular
 *      exploit to work reliably.
 *   6. A ret2win-style overflow redirects execution to backdoor_shell()
 *      below -- real code, compiled into this binary, NEVER called by
 *      any normal control-flow path (that absence of any `call` to it
 *      is itself the tell, once you're reading the disassembly) -- for
 *      a genuine attacker-controlled return-address hijack, not a
 *      simulated one.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#define PORT 8900
#define CORE_SECRET_LEN 16      /* disclosed via DEBUG_BUILD_TAG -- see above */
#define MAC_LEN 32              /* full SHA-256 digest, NOT truncated -- truncating
                                  * would also truncate the internal state a length-
                                  * extension attack needs to resume hashing from. */
#define MAC_HEX_LEN (MAC_LEN * 2)
#define MAX_MSG_RAW 200         /* generous headroom for original message + SHA-256
                                  * glue padding + an attacker-appended command */

/* Left in from a pre-audit debug build -- never referenced by any real
 * logic, but still linked into .rodata, so `strings` on the stripped
 * binary finds it with zero reversing required. States the scheme,
 * the key length, and the attack in the engineers' own words. The
 * flag substring is exactly 15 bytes ("HLC{" + 10 hex chars + "}");
 * entrypoint.sh binary-patches it in place once CTF_SECRET is known,
 * same trick as every other Ironveil daemon. */
static const char *DEBUG_BUILD_TAG =
    "scheme=sha256-concat(secret||msg) NOT-HMAC keylen=16 "
    "attack=length-extension-signature-forge unlock-cmd=DEBUG-UNLOCK "
    "debug-cmd=DEBUG-DUMP bug=unbounded-stack-write-no-bounds-check "
    "HLC{XXXXXXXXXX}";

/* Fixed/narrative -- the SAME value backdoor_shell() leaks once a
 * player's overflow actually lands. entrypoint.sh sets this exact
 * Linux account password too. */
static const char *SVC_PASSWORD = "Stack-Smash-Sorry!3";

static char CTF_SECRET[256];
static char BOX_ID[128] = "ironveil-god-core";
static time_t START_TIME;
static unsigned char CORE_SECRET[CORE_SECRET_LEN];

/* Per-connection state (this daemon forks one child per client, so a
 * plain global is correctly scoped to "this session" -- the same
 * design DEBUG-UNLOCK's own narrative requires: unlocking the debug
 * command only ever applies to the connection that forged it). */
static int g_debug_unlocked = 0;
static int g_client_fd = -1;

/* ---- box flags (HMAC-SHA256(CTF_SECRET, "box_id:n")[:10], same
 * scheme as every other box on this platform -- completely separate
 * from the vulnerable CORE_SECRET / sha256-concat MAC above). ---- */
static void hlc_flag(int n, char *out, size_t outsz) {
    unsigned char *digest;
    unsigned int len;
    char msg[160];
    snprintf(msg, sizeof(msg), "%s:%d", BOX_ID, n);
    digest = HMAC(EVP_sha256(), CTF_SECRET, (int)strlen(CTF_SECRET),
                  (unsigned char *)msg, strlen(msg), NULL, &len);
    char hex[65];
    for (unsigned int i = 0; i < len; i++) sprintf(hex + i * 2, "%02x", digest[i]);
    hex[len * 2] = '\0';
    snprintf(out, outsz, "HLC{%.10s}", hex);
}

static void send_line(int fd, const char *s) {
    write(fd, s, strlen(s));
}

/*
 * THE naive, length-extension-vulnerable MAC. sig = SHA256(CORE_SECRET
 * || message), full 32-byte digest. Deliberately NOT HMAC -- see the
 * file header. msglen is capped by the caller at MAX_MSG_RAW so this
 * internal scratch buffer itself never overflows; the real, intended
 * vulnerability lives in debug_dump() below, not here.
 */
static void core_mac(const unsigned char *msg, size_t msglen, unsigned char *out /* MAC_LEN */) {
    unsigned char buf[CORE_SECRET_LEN + MAX_MSG_RAW];
    unsigned int outlen;
    memcpy(buf, CORE_SECRET, CORE_SECRET_LEN);
    memcpy(buf + CORE_SECRET_LEN, msg, msglen);
    EVP_Digest(buf, CORE_SECRET_LEN + msglen, out, &outlen, EVP_sha256(), NULL);
}

static int hex_decode_var(const char *hex, unsigned char *out, size_t max_out, size_t *outlen) {
    size_t hexlen = strlen(hex);
    if (hexlen == 0 || (hexlen % 2) != 0) return -1;
    size_t n = hexlen / 2;
    if (n > max_out) return -1;
    for (size_t i = 0; i < n; i++) {
        unsigned int byte;
        if (sscanf(hex + i * 2, "%2x", &byte) != 1) return -1;
        out[i] = (unsigned char)byte;
    }
    *outlen = n;
    return 0;
}

static void hex_encode(const unsigned char *in, size_t inlen, char *out) {
    for (size_t i = 0; i < inlen; i++) sprintf(out + i * 2, "%02x", in[i]);
    out[inlen * 2] = '\0';
}

static int bytes_end_with(const unsigned char *msg, size_t msglen, const char *suffix) {
    size_t slen = strlen(suffix);
    if (msglen < slen) return 0;
    return memcmp(msg + (msglen - slen), suffix, slen) == 0;
}

/*
 * NEVER CALLED from any normal control-flow path in this binary --
 * that's the point. Only a successful return-address hijack out of
 * debug_dump()'s overflow reaches this code. Real function, real
 * machine code, compiled in; reachable purely via a crafted stack
 * buffer overflow, same as any ret2win-style pwn target.
 */
static void backdoor_shell(void) {
    char f6[64], f7[64];
    hlc_flag(6, f6, sizeof(f6));
    hlc_flag(7, f7, sizeof(f7));
    char msg[1024];
    snprintf(msg, sizeof(msg),
        "OK DEBUG-DUMP: unreachable backdoor function reached via a hijacked return\n"
        "address -- stack buffer overflow -> RCE confirmed, not just a crash.\n"
        "Flag: %s\n"
        "[+] leaking field-ops console credential for SSH foothold...\n"
        "user: svc_ironveil\n"
        "pass: %s\n"
        "Flag: %s\n", f6, SVC_PASSWORD, f7);
    if (g_client_fd >= 0) write(g_client_fd, msg, strlen(msg));
    fflush(NULL);
    _exit(0);
}

/*
 * THE memory-safety bug: data (len bytes, attacker-controlled on both
 * axes) is copied into a fixed 64-byte stack array with NO bounds
 * check whatsoever against sizeof(dumpbuf) -- a plain memcpy() with an
 * attacker-controlled length, the unbounded-write sibling of
 * strcpy()/gets(). memcpy() (rather than strcpy) is used deliberately
 * so an embedded NUL byte inside a crafted return address can't
 * prematurely truncate the copy the way it would with a
 * NUL-terminated-string primitive -- the bug and the resulting
 * overflow are identical either way; this only changes which
 * standard, extremely common C idiom demonstrates it (an unbounded
 * `memcpy(dst, src, attacker_len)` into a fixed stack buffer is one of
 * the single most common real-world stack-overflow bug patterns).
 *
 * Only reachable at all once DEBUG-UNLOCK's forged signature has set
 * g_debug_unlocked for this connection -- the caller enforces that.
 */
static void debug_dump(const unsigned char *data, size_t len) {
    char dumpbuf[64];
    memcpy(dumpbuf, data, len);            /* <-- THE bug: no bound vs sizeof(dumpbuf) */
    if (len < sizeof(dumpbuf)) {
        char reply[256];
        char safe[sizeof(dumpbuf) + 1];
        memcpy(safe, dumpbuf, len);
        safe[len] = '\0';
        snprintf(reply, sizeof(reply), "OK DUMP: %s\n", safe);
        write(g_client_fd, reply, strlen(reply));
    }
    /* len >= sizeof(dumpbuf): the saved frame pointer and/or return
     * address are now (at least partially) attacker-controlled.
     * Falling through to this function's normal epilogue is exactly
     * what lets that take effect -- no special handling here, which
     * is itself the point. */
}

static void handle_client(int fd) {
    g_client_fd = fd;
    g_debug_unlocked = 0;

    char f1[64];
    hlc_flag(1, f1, sizeof(f1));

    char banner[1024];
    snprintf(banner, sizeof(banner),
        "=== IRONVEIL CORE RELAY v1 ===\n"
        "Backbone command relay for the entire Ironveil field-radio estate.\n"
        "Privileged commands require a Core signature: SHA-256(secret||message),\n"
        "full digest, hex-encoded. Final box of the first external audit.\n"
        "Recon flag: %s\n"
        "Commands: HELP, STATUS, CORE-AUTH <msg_hex> <mac_hex>, DEBUG-DUMP <data>\n",
        f1);
    send_line(fd, banner);

    char buf[256];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        if (n <= 0) break;
        while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) n--;

        /* DEBUG-DUMP needs the RAW bytes (embedded NULs and all) past
         * the command word, by exact length -- handled before the
         * NUL-terminated-string parsing below touches buf. */
        if (n >= 11 && memcmp(buf, "DEBUG-DUMP ", 11) == 0) {
            if (!g_debug_unlocked) {
                send_line(fd, "ERR LOCKED -- forge a DEBUG-UNLOCK signature via CORE-AUTH first\n");
            } else {
                debug_dump((unsigned char *)buf + 11, (size_t)(n - 11));
                /* if debug_dump() returns here at all, the connection
                 * is still fine (no overflow, or a harmless one); if
                 * it doesn't return here, either the child just
                 * crashed on a garbage return address, or execution
                 * is inside backdoor_shell() instead, which has
                 * already written its own reply and exited. */
            }
            continue;
        }

        buf[n] = '\0';

        char reply[2048];
        char cmd[32] = {0}, msg_hex[512] = {0}, mac_hex[80] = {0};
        sscanf(buf, "%31s %511s %79s", cmd, msg_hex, mac_hex);

        if (strcmp(cmd, "HELP") == 0) {
            snprintf(reply, sizeof(reply),
                "STATUS                         -- health + a sample signed packet\n"
                "CORE-AUTH <msg_hex> <mac_hex>  -- submit a signed command. msg_hex is\n"
                "                                  the hex-encoded raw message bytes;\n"
                "                                  mac_hex is the %d-byte (hex) Core\n"
                "                                  signature over those exact bytes.\n"
                "DEBUG-DUMP <data>              -- debug echo command. LOCKED until a\n"
                "                                  forged CORE-AUTH unlocks it.\n",
                MAC_LEN);
        } else if (strcmp(cmd, "STATUS") == 0) {
            char f3[64];
            hlc_flag(3, f3, sizeof(f3));
            unsigned char real_mac[MAC_LEN];
            char mac_hex_out[MAC_HEX_LEN + 1];
            core_mac((const unsigned char *)"CORE-PING", 9, real_mac);
            hex_encode(real_mac, MAC_LEN, mac_hex_out);
            long uptime = (long)(time(NULL) - START_TIME);
            snprintf(reply, sizeof(reply),
                "Status: NOMINAL.\nuptime_seconds: %ld\n"
                "Sample signed packet captured from field telemetry (replay candidate):\n"
                "  msg=CORE-PING  mac=%s\n"
                "Flag: %s\n", uptime, mac_hex_out, f3);
        } else if (strcmp(cmd, "CORE-AUTH") == 0) {
            if (msg_hex[0] == '\0' || mac_hex[0] == '\0') {
                snprintf(reply, sizeof(reply), "ERR USAGE: CORE-AUTH <msg_hex> <mac_hex>\n");
            } else if (strlen(mac_hex) != MAC_HEX_LEN) {
                snprintf(reply, sizeof(reply), "ERR BAD SIGNATURE FORMAT (need %d hex chars)\n", MAC_HEX_LEN);
            } else {
                unsigned char msg_raw[MAX_MSG_RAW];
                size_t msg_len;
                if (hex_decode_var(msg_hex, msg_raw, sizeof(msg_raw), &msg_len) != 0) {
                    snprintf(reply, sizeof(reply), "ERR BAD MESSAGE HEX (max %d raw bytes)\n", MAX_MSG_RAW);
                } else {
                    unsigned char submitted[MAC_LEN];
                    size_t sublen;
                    if (hex_decode_var(mac_hex, submitted, sizeof(submitted), &sublen) != 0 || sublen != MAC_LEN) {
                        snprintf(reply, sizeof(reply), "ERR BAD SIGNATURE HEX\n");
                    } else {
                        unsigned char real_mac[MAC_LEN];
                        core_mac(msg_raw, msg_len, real_mac);
                        if (memcmp(submitted, real_mac, MAC_LEN) != 0) {
                            snprintf(reply, sizeof(reply), "ERR INVALID SIGNATURE\n");
                        } else if (bytes_end_with(msg_raw, msg_len, "CORE-SELFTEST")) {
                            char f4[64];
                            hlc_flag(4, f4, sizeof(f4));
                            snprintf(reply, sizeof(reply),
                                "OK CORE-SELFTEST: forged signature accepted for a message this\n"
                                "unit was never shown before. CORE_SECRET never read.\n"
                                "Flag: %s\n", f4);
                        } else if (bytes_end_with(msg_raw, msg_len, "DEBUG-UNLOCK")) {
                            g_debug_unlocked = 1;
                            char f5[64];
                            hlc_flag(5, f5, sizeof(f5));
                            snprintf(reply, sizeof(reply),
                                "OK DEBUG-UNLOCK: forged signature accepted. Debug command\n"
                                "DEBUG-DUMP <data> is now unlocked for this connection only.\n"
                                "Flag: %s\n", f5);
                        } else if (msg_len == 9 && memcmp(msg_raw, "CORE-PING", 9) == 0) {
                            snprintf(reply, sizeof(reply), "OK PING\n");
                        } else {
                            snprintf(reply, sizeof(reply),
                                "OK: signature valid, but no handler registered for this command.\n");
                        }
                    }
                }
            }
        } else {
            snprintf(reply, sizeof(reply), "ERR UNKNOWN COMMAND\n");
        }
        write(fd, reply, strlen(reply));
    }
    close(fd);
}

int main(void) {
    const char *secret = getenv("CTF_SECRET");
    if (!secret) { fprintf(stderr, "CTF_SECRET must be set\n"); return 1; }
    snprintf(CTF_SECRET, sizeof(CTF_SECRET), "%s", secret);
    fprintf(stderr, "build tag: %s\n", DEBUG_BUILD_TAG);

    if (RAND_bytes(CORE_SECRET, CORE_SECRET_LEN) != 1) {
        fprintf(stderr, "failed to generate Core signing secret\n");
        return 1;
    }

    START_TIME = time(NULL);
    fprintf(stderr, "[*] Core signing secret generated (%d bytes, never written to disk).\n", CORE_SECRET_LEN);

    signal(SIGCHLD, SIG_IGN);

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(PORT);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0) { perror("bind"); return 1; }
    if (listen(srv, 16) < 0) { perror("listen"); return 1; }

    fprintf(stderr, "ironcored listening on :%d\n", PORT);
    for (;;) {
        int fd = accept(srv, NULL, NULL);
        if (fd < 0) continue;
        pid_t pid = fork();
        if (pid == 0) {
            close(srv);
            handle_client(fd);
            _exit(0);
        }
        close(fd);
    }
    return 0;
}
