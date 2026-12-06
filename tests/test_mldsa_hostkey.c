/* Copyright (C) The libssh2 project and its contributors.
 *
 * The ssh-mldsa44-ed25519 host key method against signatures OpenSSH 10.6
 * made with ssh-keygen -Y sign, in mldsa44_ed25519/: the method's sig_verify
 * gets the SSH signature blob and the data SSHSIG signs, the way a key
 * exchange passes it the exchange hash. Both halves of the composite have to
 * verify, so a flipped bit in either half, another algorithm name, a changed
 * message or a valid signature over another message are refused.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "session_fixture.h"

#include <stdio.h>
#include <stdlib.h>

#if LIBSSH2_MLDSA

static int failures = 0;

static void expect(const char *what, int ok)
{
    if(!ok) {
        fprintf(stderr, "%s: FAILED\n", what);
        failures++;
    }
}

static unsigned char *read_file(const char *name, size_t *len)
{
    char path[64];
    const char *file;
    unsigned char *data = NULL;
    FILE *f;
    long size;

    snprintf(path, sizeof(path), "mldsa44_ed25519/%s", name);
    file = srcdir_path(path);
    f = fopen(file, "rb");
    *len = 0;
    if(!f) {
        fprintf(stderr, "cannot read %s\n", file);
        return NULL;
    }
    if(fseek(f, 0, SEEK_END) == 0 && (size = ftell(f)) > 0 &&
       fseek(f, 0, SEEK_SET) == 0) {
        data = malloc((size_t)size);
        if(data)
            *len = fread(data, 1, (size_t)size, f);
    }
    fclose(f);
    return data;
}

/* the signature blob in an SSHSIG blob, and the data it signs: "SSHSIG",
   namespace, reserved and hash algorithm, then the SHA-512 of message */
static int sshsig(const unsigned char *blob, size_t len,
                  const unsigned char *message, size_t message_len,
                  const unsigned char **sig, size_t *sig_len,
                  unsigned char **signed_data, size_t *signed_len)
{
    const unsigned char *field[5];
    size_t field_len[5];
    const unsigned char *p = blob + 10; /* "SSHSIG" and version */
    unsigned char hash[64];
    unsigned char *s;
    int i;

    for(i = 0; i < 5; i++) {
        if((size_t)(p - blob) + 4 > len)
            return -1;
        field_len[i] = _libssh2_ntohu32(p);
        field[i] = p + 4;
        if(field_len[i] > len - (size_t)(field[i] - blob))
            return -1;
        p += 4 + field_len[i];
    }
    /* fields: public key, namespace, reserved, hash algorithm, signature */
    *sig = field[4];
    *sig_len = field_len[4];

    if(_libssh2_sha512(message, message_len, hash))
        return -1;
    *signed_len = 6 + 4 + field_len[1] + 4 + field_len[2] +
                  4 + field_len[3] + 4 + sizeof(hash);
    s = *signed_data = malloc(*signed_len);
    if(!s)
        return -1;
    memcpy(s, "SSHSIG", 6);
    s += 6;
    for(i = 1; i <= 3; i++) {
        _libssh2_store_str(&s, (const char *)field[i], field_len[i]);
    }
    _libssh2_store_str(&s, (const char *)hash, sizeof(hash));
    return 0;
}

static int verify(LIBSSH2_SESSION *session,
                  const LIBSSH2_HOSTKEY_METHOD *method, void **abstract,
                  const unsigned char *sig, size_t sig_len,
                  const unsigned char *data, size_t data_len)
{
    return method->sig_verify(session, sig, sig_len, data, data_len,
                              abstract) == 0;
}

int main(int argc, char *argv[])
{
    LIBSSH2_SESSION *session;
    const LIBSSH2_HOSTKEY_METHOD **methods;
    const LIBSSH2_HOSTKEY_METHOD *method = NULL;
    unsigned char *pub, *bad;
    unsigned char *signed1 = NULL;
    size_t pub_len, signed1_len = 0;
    void *abstract = NULL;
    int i, classical_after = 0;
    (void)argv;
    (void)argc;

    if(libssh2_init(0)) {
        fprintf(stderr, "libssh2_init() failed\n");
        return 1;
    }
    session = libssh2_session_init();

    /* last but for its certificate, so servers keep presenting the classical
       key a client has stored until one is learned and asked for */
    methods = libssh2_hostkey_methods();
    for(i = 0; methods[i]; i++) {
        if(!strcmp(methods[i]->name, "ssh-mldsa44-ed25519"))
            method = methods[i];
        else if(method && strncmp(methods[i]->name, "ssh-mldsa44-ed25519",
                                  strlen("ssh-mldsa44-ed25519")))
            classical_after = 1;
    }
    if(!method) {
        fprintf(stderr, "ssh-mldsa44-ed25519 not compiled in\n");
        return 1;
    }
    expect("no classical host key method after ssh-mldsa44-ed25519",
           !classical_after);

    pub = read_file("pub.bin", &pub_len);
    expect("init with the OpenSSH 10.6 public key blob",
           pub && method->init(session, pub, pub_len, &abstract) == 0);

    for(i = 1; i <= 5; i++) {
        char name[16];
        unsigned char *sig_file, *message, *signed_data = NULL;
        const unsigned char *sig = NULL;
        size_t sig_file_len, message_len, sig_len = 0, signed_len = 0;

        snprintf(name, sizeof(name), "sig%d.bin", i);
        sig_file = read_file(name, &sig_file_len);
        snprintf(name, sizeof(name), "msg%d", i);
        message = read_file(name, &message_len);
        if(!sig_file || !message ||
           sshsig(sig_file, sig_file_len, message, message_len,
                  &sig, &sig_len, &signed_data, &signed_len)) {
            expect("read signature and message", 0);
            free(sig_file);
            free(message);
            continue;
        }

        expect("verify an OpenSSH 10.6 signature",
               verify(session, method, &abstract, sig, sig_len,
                      signed_data, signed_len));

        if(i == 1) {
            unsigned char *copy = malloc(sig_len);
            if(copy) {
                /* name (4 + 19) and length (4), then ML-DSA-44 (2420) and
                   Ed25519 (64) */
                memcpy(copy, sig, sig_len);
                copy[27 + 100] ^= 1;
                expect("refuse a flipped bit in the ML-DSA half",
                       !verify(session, method, &abstract, copy, sig_len,
                               signed_data, signed_len));
                memcpy(copy, sig, sig_len);
                copy[27 + 2420 + 10] ^= 1;
                expect("refuse a flipped bit in the Ed25519 half",
                       !verify(session, method, &abstract, copy, sig_len,
                               signed_data, signed_len));
                memcpy(copy, sig, sig_len);
                copy[10] ^= 1;
                expect("refuse another algorithm name",
                       !verify(session, method, &abstract, copy, sig_len,
                               signed_data, signed_len));
                free(copy);
            }
            expect("refuse a truncated signature",
                   !verify(session, method, &abstract, sig, sig_len - 1,
                           signed_data, signed_len));
            expect("refuse an empty signature",
                   !verify(session, method, &abstract, sig, 0,
                           signed_data, signed_len));
            signed_data[signed_len - 1] ^= 1;
            expect("refuse a changed message",
                   !verify(session, method, &abstract, sig, sig_len,
                           signed_data, signed_len));
            signed_data[signed_len - 1] ^= 1;

            signed1 = signed_data;
            signed1_len = signed_len;
            signed_data = NULL;
        }
        else if(i == 2 && signed1) {
            expect("refuse a valid signature over another message",
                   !verify(session, method, &abstract, sig, sig_len,
                           signed1, signed1_len));
        }
        free(signed_data);
        free(sig_file);
        free(message);
    }
    free(signed1);

    method->dtor(session, &abstract);
    expect("dtor forgets the key", abstract == NULL);

    if(pub) {
        bad = malloc(pub_len);
        if(bad) {
            memcpy(bad, pub, pub_len);
            expect("refuse a public key blob one byte short",
                   method->init(session, bad, pub_len - 1, &abstract) != 0);
            bad[10] ^= 1;
            expect("refuse a public key blob with another name",
                   method->init(session, bad, pub_len, &abstract) != 0);
            expect("refuse an empty public key blob",
                   method->init(session, bad, 0, &abstract) != 0);
            free(bad);
        }

        /* the first key is freed, which shows under AddressSanitizer */
        method->init(session, pub, pub_len, &abstract);
        expect("init again over a key",
               method->init(session, pub, pub_len, &abstract) == 0);
        method->dtor(session, &abstract);
        free(pub);
    }

    srcdir_path(NULL);
    libssh2_session_free(session);
    libssh2_exit();
    return failures ? 1 : 0;
}

#else

int main(void)
{
    fprintf(stderr, "Test skipped: ssh-mldsa44-ed25519 not compiled in.\n");
    return 0;
}

#endif
