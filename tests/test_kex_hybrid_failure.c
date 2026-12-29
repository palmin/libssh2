/* Copyright (C) The libssh2 project and its contributors.
 *
 * A failure to hash the shared secret of a hybrid key exchange ends the
 * handshake with a key exchange failure. The ML-KEM hybrids recorded such a
 * failure in a variable they did not return, so the key exchange counted as
 * done without keys and the handshake went on. The OpenSSL backend hashes
 * through EVP_DigestUpdate, which this statically linked test replaces with a
 * copy that fails the first hash of a 64 byte input, the shared secret in both
 * mlkem768x25519-sha256 and sntrup761x25519-sha512, and passes everything else
 * on to libcrypto's.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE /* RTLD_NEXT */
#endif

#include "runner.h"
#include "openssh_fixture.h"

#include <stdio.h>

#ifdef LIBSSH2_OPENSSL

#include <dlfcn.h>
#include <openssl/evp.h>

typedef int (*digest_update_function)(EVP_MD_CTX *, const void *, size_t);

static int fail_next_secret_hash;
static int secret_hashes;

int EVP_DigestUpdate(EVP_MD_CTX *ctx, const void *data, size_t count)
{
    static digest_update_function update;

    if(!update)
        *(void **)(&update) = dlsym(RTLD_NEXT, "EVP_DigestUpdate");
    if(count == 64) {
        secret_hashes++;
        if(fail_next_secret_hash) {
            fail_next_secret_hash = 0;
            return 0;
        }
    }
    return update ? update(ctx, data, count) : 0;
}

/* a handshake offering only kex, failing the hash of its shared secret when
   fail is set; libssh2_session_handshake's result, and in hashes how many
   64 byte inputs it hashed */
static int handshake(const char *kex, int fail, int *hashes)
{
    char prefs[128];
    libssh2_socket_t sock = open_socket_to_openssh_server();
    LIBSSH2_SESSION *session;
    int rc;

    if(sock == LIBSSH2_INVALID_SOCKET)
        return -1;
    session = libssh2_session_init();
    if(!session) {
        close_socket_to_openssh_server(sock);
        return -1;
    }

    snprintf(prefs, sizeof(prefs),
             "%s,ext-info-c,kex-strict-c-v00@openssh.com", kex);
    rc = libssh2_session_method_pref(session, LIBSSH2_METHOD_KEX, prefs);
    if(!rc) {
        secret_hashes = 0;
        fail_next_secret_hash = fail;
        rc = libssh2_session_handshake(session, sock);
        fail_next_secret_hash = 0;
        *hashes = secret_hashes;
    }

    if(!rc)
        libssh2_session_disconnect(session, "done");
    libssh2_session_free(session);
    close_socket_to_openssh_server(sock);
    return rc;
}

int test(LIBSSH2_SESSION *session)
{
    static const char *const methods[] = {
        "mlkem768x25519-sha256",
        "sntrup761x25519-sha512",
        NULL
    };
    const char *const *kex;
    int tested = 0;
    int failures = 0;
    (void)session;

    for(kex = methods; *kex; kex++) {
        int hashes = 0;
        int rc = handshake(*kex, 0, &hashes);
        if(rc) {
            fprintf(stderr, "%s: not offered by the server (%d), skipped\n",
                    *kex, rc);
            continue;
        }
        if(hashes < 1) {
            fprintf(stderr, "%s: hashed no 64 byte shared secret\n", *kex);
            failures++;
            continue;
        }

        rc = handshake(*kex, 1, &hashes);
        if(rc != LIBSSH2_ERROR_KEY_EXCHANGE_FAILURE) {
            fprintf(stderr, "%s: a failed hash of the shared secret ended "
                    "the handshake with %d, not a key exchange failure\n",
                    *kex, rc);
            failures++;
        }
        tested++;
    }

    if(!tested) {
        fprintf(stderr, "the server offers none of the hybrid methods\n");
        failures++;
    }
    return failures;
}

#else

int test(LIBSSH2_SESSION *session)
{
    (void)session;
    fprintf(stderr, "Test skipped: needs the OpenSSL backend.\n");
    return 0;
}

#endif
