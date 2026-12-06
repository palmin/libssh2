/* Copyright (C) The libssh2 project and its contributors.
 *
 * The hybrid key exchanges hash the classical shared secret at its fixed
 * length, 32 bytes for X25519 and P-256 and 48 for P-384, leading zero bytes
 * included. _libssh2_bn_to_bin drops them, which made about one key exchange
 * in 256 fail until the secret was written at its fixed length.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "libssh2_priv.h"

#include <stdio.h>

/* where kex.c has the hybrids: sntrup761 needs Ed25519 and ECDSA */
#if (LIBSSH2_ED25519 && LIBSSH2_ECDSA) || \
    ((LIBSSH2_ECDSA || LIBSSH2_ED25519) && LIBSSH2_MLKEM)

/* writes secret, as a key exchange's bignum, into len bytes and checks the
   result: the secret itself, or -1 when want_failure is set */
static int check(const char *what, const unsigned char *secret,
                 size_t secret_len, size_t len, int want_failure)
{
    unsigned char out[64];
    _libssh2_bn *bn = _libssh2_bn_init();
    int rc;
    int failed = 0;

    memset(out, 0xff, sizeof(out));
    if(!bn || _libssh2_bn_from_bin(bn, secret_len, secret)) {
        fprintf(stderr, "%s: no bignum\n", what);
        if(bn)
            _libssh2_bn_free(bn);
        return 1;
    }

    rc = _libssh2_kex_hybrid_secret_to_bin(bn, out, len);
    if(want_failure) {
        if(rc != -1) {
            fprintf(stderr, "%s: wrote %d instead of failing\n", what, rc);
            failed = 1;
        }
    }
    else if(rc || len != secret_len || memcmp(out, secret, len)) {
        fprintf(stderr, "%s: not written as its %d bytes\n", what, (int)len);
        failed = 1;
    }
    if(out[len] != 0xff) {
        fprintf(stderr, "%s: written past %d bytes\n", what, (int)len);
        failed = 1;
    }

    _libssh2_bn_free(bn);
    return failed;
}

int main(int argc, char *argv[])
{
    unsigned char secret[49];
    int failures = 0;
    (void)argv;
    (void)argc;

    if(libssh2_init(0)) {
        fprintf(stderr, "libssh2_init() failed\n");
        return 1;
    }

    memset(secret, 0x5a, sizeof(secret));
    failures += check("32 byte secret", secret, 32, 32, 0);

    secret[0] = 0;
    failures += check("32 byte secret starting with a zero byte",
                      secret, 32, 32, 0);

    secret[1] = 0;
    failures += check("32 byte secret starting with two zero bytes",
                      secret, 32, 32, 0);

    failures += check("48 byte P-384 secret starting with zero bytes",
                      secret, 48, 48, 0);

    memset(secret, 0x5a, sizeof(secret));
    failures += check("33 byte secret for 32 bytes", secret, 33, 32, 1);

    memset(secret, 0, sizeof(secret));
    failures += check("secret of zero bytes only", secret, 32, 32, 1);

    libssh2_exit();
    return failures ? 1 : 0;
}

#else

int main(void)
{
    fprintf(stderr, "Test skipped: no hybrid key exchange compiled in.\n");
    return 0;
}

#endif
