/* Copyright (C) Sara Golemon <sarag@libssh2.org>
 * Copyright (C) Daniel Stenberg
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the documentation
 *    and/or other materials provided with the distribution.
 *
 * 3. Neither the name of the copyright holder nor the names of its
 *    contributors may be used to endorse or promote products derived from this
 *    software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "libssh2_priv.h"

#include "packet.h"
#include "session.h"
#include "transport.h"

#if LIBSSH2_RSA
/* *********
 * ssh-rsa *
 ********* */

/*
 * Shutdown the host key
 */
static int hostkey_method_ssh_rsa_dtor(LIBSSH2_SESSION *session,
                                       void **abstract)
{
    ssh2_rsa_ctx *rsa = (ssh2_rsa_ctx *)(*abstract);

    if(rsa)
        ssh2_rsa_free(rsa, session);

    *abstract = NULL;

    return 0;
}

/*
 * Initialize the server host key working area with e/n pair
 */
static int hostkey_method_ssh_rsa_init(LIBSSH2_SESSION *session,
                                       const unsigned char *hostkey_data,
                                       size_t hostkey_data_len,
                                       void **abstract)
{
    ssh2_rsa_ctx *rsa;
    unsigned char *e, *n, *type;
    size_t e_len, n_len, type_len;
    struct string_buf buf;

    if(*abstract) {
        hostkey_method_ssh_rsa_dtor(session, abstract);
        *abstract = NULL;
    }

    if(hostkey_data_len < 19) {
        ssh2_deb((session, LIBSSH2_TRACE_ERROR, "host key length too short"));
        return -1;
    }

    buf.data = SSH2_UNCONST(hostkey_data);
    buf.dataptr = buf.data;
    buf.len = hostkey_data_len;

    if(ssh2_get_string(&buf, &type, &type_len))
        return -1;

    /* we accept one of 3 header types */
    if(!SSH2_IS_LITERAL(type, type_len, "ssh-rsa") &&
       !SSH2_IS_LITERAL(type, type_len, "rsa-sha2-256") &&
       !SSH2_IS_LITERAL(type, type_len, "rsa-sha2-512")) {
        ssh2_deb((session, LIBSSH2_TRACE_ERROR, "unexpected RSA type: %.*s",
                  (int)type_len, type));
        return -1;
    }

    if(ssh2_get_string(&buf, &e, &e_len) ||
       ssh2_get_string(&buf, &n, &n_len) ||
       !ssh2_eob(&buf))
        return -1;

    if(ssh2_rsa_new(&rsa, session, e, e_len, n, n_len,
                    NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0))
        return -1;

    *abstract = rsa;

    return 0;
}

/*
 * Load a Private Key from a PEM file or blob
 */
static int hostkey_method_ssh_rsa_initPEM(LIBSSH2_SESSION *session,
                                          const char *privkeyfile,
                                          const char *privkeyblob,
                                          size_t privkeyblob_len,
                                          const char *passphrase,
                                          void **abstract)
{
    ssh2_rsa_ctx *rsa;

    if(*abstract) {
        hostkey_method_ssh_rsa_dtor(session, abstract);
        *abstract = NULL;
    }

    if(ssh2_rsa_new_priv(&rsa, session,
                         privkeyfile, privkeyblob, privkeyblob_len,
                         passphrase))
        return -1;

    *abstract = rsa;

    return 0;
}

#if LIBSSH2_RSA_SHA1
/*
 * Verify signature created by remote
 */
static int hostkey_method_ssh_rsa_sig_verify(LIBSSH2_SESSION *session,
                                             const unsigned char *sig,
                                             size_t sig_len,
                                             const unsigned char *m,
                                             size_t m_len, void **abstract)
{
    ssh2_rsa_ctx *rsa = (ssh2_rsa_ctx *)(*abstract);

    /* Skip past keyname_len(4) + keyname(7){"ssh-rsa"} + signature_len(4) */
    if(sig_len <= 15)
        return -1;

    sig += 15;
    sig_len -= 15;
    return ssh2_rsa_sha1_verify(rsa, session, sig, sig_len, m, m_len);
}

/*
 * Construct a signature from an array of vectors
 */
static int hostkey_method_ssh_rsa_signv(LIBSSH2_SESSION *session,
                                        unsigned char **signature,
                                        size_t *signature_len,
                                        int veccount,
                                        const struct iovec datavec[],
                                        void **abstract)
{
    ssh2_rsa_ctx *rsa = (ssh2_rsa_ctx *)(*abstract);
#ifdef ssh2_rsa_sha1_signv
    return ssh2_rsa_sha1_signv(rsa, session, signature, signature_len,
                               veccount, datavec);
#else
    int i;
    unsigned char hash[SSH2_SHA1_DIG_LEN];
    ssh2_hash_ctx ctx;

    if(!ssh2_hash_init(&ctx, SSH2_SHA1_ALG))
        return -1;
    for(i = 0; i < veccount; i++) {
        if(!ssh2_hash_update(&ctx, datavec[i].iov_base, datavec[i].iov_len)) {
            (void)ssh2_hash_final(&ctx, hash, sizeof(hash));
            return -1;
        }
    }
    if(!ssh2_hash_final(&ctx, hash, sizeof(hash)))
        return -1;

    if(ssh2_rsa_sha1_sign(rsa, session, hash, SSH2_SHA1_DIG_LEN,
                          signature, signature_len))
        return -1;

    return 0;
#endif
}
#endif /* LIBSSH2_RSA_SHA1 */

#if LIBSSH2_RSA_SHA2
/*
 * Verify signature created by remote
 */
static int hostkey_method_ssh_rsa_sha2_256_sig_verify(
    LIBSSH2_SESSION *session,
    const unsigned char *sig,
    size_t sig_len,
    const unsigned char *m,
    size_t m_len, void **abstract)
{
    ssh2_rsa_ctx *rsa = (ssh2_rsa_ctx *)(*abstract);

    /* Skip past keyname_len(4) + keyname(12){"rsa-sha2-256"} +
       signature_len(4) */
    if(sig_len <= 20)
        return -1;

    sig += 20;
    sig_len -= 20;
    return ssh2_rsa_sha2_verify(rsa, session, SSH2_SHA256_DIG_LEN,
                                sig, sig_len, m, m_len);
}

/*
 * Construct a signature from an array of vectors
 */
static int hostkey_method_ssh_rsa_sha2_256_signv(LIBSSH2_SESSION *session,
                                                 unsigned char **signature,
                                                 size_t *signature_len,
                                                 int veccount,
                                                 const struct iovec datavec[],
                                                 void **abstract)
{
    ssh2_rsa_ctx *rsa = (ssh2_rsa_ctx *)(*abstract);
#ifdef ssh2_rsa_sha2_256_signv
    return ssh2_rsa_sha2_256_signv(rsa, session, signature, signature_len,
                                   veccount, datavec);
#else
    int i;
    unsigned char hash[SSH2_SHA256_DIG_LEN];
    ssh2_hash_ctx ctx;

    if(!ssh2_hash_init(&ctx, SSH2_SHA256_ALG))
        return -1;
    for(i = 0; i < veccount; i++) {
        if(!ssh2_hash_update(&ctx, datavec[i].iov_base, datavec[i].iov_len)) {
            (void)ssh2_hash_final(&ctx, hash, sizeof(hash));
            return -1;
        }
    }
    if(!ssh2_hash_final(&ctx, hash, sizeof(hash)))
        return -1;

    if(ssh2_rsa_sha2_sign(rsa, session, hash, SSH2_SHA256_DIG_LEN,
                          signature, signature_len))
        return -1;

    return 0;
#endif
}

/*
 * Verify signature created by remote
 */
static int hostkey_method_ssh_rsa_sha2_512_sig_verify(
    LIBSSH2_SESSION *session,
    const unsigned char *sig,
    size_t sig_len,
    const unsigned char *m,
    size_t m_len, void **abstract)
{
    ssh2_rsa_ctx *rsa = (ssh2_rsa_ctx *)(*abstract);
    (void)session;

    /* Skip past keyname_len(4) + keyname(12){"rsa-sha2-512"} +
       signature_len(4) */
    if(sig_len <= 20)
        return -1;

    sig += 20;
    sig_len -= 20;
    return ssh2_rsa_sha2_verify(rsa, session, SSH2_SHA512_DIG_LEN,
                                sig, sig_len, m, m_len);
}

/*
 * Construct a signature from an array of vectors
 */
static int hostkey_method_ssh_rsa_sha2_512_signv(LIBSSH2_SESSION *session,
                                                 unsigned char **signature,
                                                 size_t *signature_len,
                                                 int veccount,
                                                 const struct iovec datavec[],
                                                 void **abstract)
{
    ssh2_rsa_ctx *rsa = (ssh2_rsa_ctx *)(*abstract);
#ifdef ssh2_rsa_sha2_512_signv
    return ssh2_rsa_sha2_512_signv(rsa, session, signature, signature_len,
                                   veccount, datavec);
#else
    int i;
    unsigned char hash[SSH2_SHA512_DIG_LEN];
    ssh2_hash_ctx ctx;

    if(!ssh2_hash_init(&ctx, SSH2_SHA512_ALG))
        return -1;
    for(i = 0; i < veccount; i++) {
        if(!ssh2_hash_update(&ctx, datavec[i].iov_base, datavec[i].iov_len)) {
            (void)ssh2_hash_final(&ctx, hash, sizeof(hash));
            return -1;
        }
    }
    if(!ssh2_hash_final(&ctx, hash, sizeof(hash)))
        return -1;

    if(ssh2_rsa_sha2_sign(rsa, session, hash, SSH2_SHA512_DIG_LEN,
                          signature, signature_len))
        return -1;

    return 0;
#endif
}
#endif /* LIBSSH2_RSA_SHA2 */

#if LIBSSH2_RSA_SHA1
static const struct hostkey_method hostkey_method_ssh_rsa = {
    "ssh-rsa",
    SSH2_SHA1_DIG_LEN,
    hostkey_method_ssh_rsa_init,
    hostkey_method_ssh_rsa_initPEM,
    hostkey_method_ssh_rsa_sig_verify,
    hostkey_method_ssh_rsa_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_rsa_dtor,
};
#endif /* LIBSSH2_RSA_SHA1 */
#if LIBSSH2_RSA_SHA2
static const struct hostkey_method hostkey_method_ssh_rsa_sha2_256 = {
    "rsa-sha2-256",
    SSH2_SHA256_DIG_LEN,
    hostkey_method_ssh_rsa_init,
    hostkey_method_ssh_rsa_initPEM,
    hostkey_method_ssh_rsa_sha2_256_sig_verify,
    hostkey_method_ssh_rsa_sha2_256_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_rsa_dtor,
};

static const struct hostkey_method hostkey_method_ssh_rsa_sha2_512 = {
    "rsa-sha2-512",
    SSH2_SHA512_DIG_LEN,
    hostkey_method_ssh_rsa_init,
    hostkey_method_ssh_rsa_initPEM,
    hostkey_method_ssh_rsa_sha2_512_sig_verify,
    hostkey_method_ssh_rsa_sha2_512_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_rsa_dtor,
};
#endif /* LIBSSH2_RSA_SHA2 */

#if LIBSSH2_RSA_SHA1 || LIBSSH2_RSA_SHA2
/*
 * Initialize the server host key cert.
 *
 * OpenSSH certificate format (PROTOCOL.certkeys):
 *   string    "ssh-rsa-cert-v01@openssh.com"
 *   string    nonce
 *   mpint     e
 *   mpint     n
 *   <trailing cert metadata we do not read>
 *
 * The rsa-sha2-{256,512}-cert-v01 types appear only in KEXINIT and the
 * signature, so all three cert variants share this blob layout and init.
 * The existing per-variant sig_verify operates on the abstract (the inner
 * RSA key ctx) and is reused verbatim.
 */
static int hostkey_method_ssh_rsa_init_cert(LIBSSH2_SESSION *session,
                                            const unsigned char *hostkey_data,
                                            size_t hostkey_data_len,
                                            void **abstract)
{
    ssh2_rsa_ctx *rsa;
    unsigned char *e, *n, *nonce;
    size_t e_len, n_len, nonce_len;
    struct string_buf buf;

    if(*abstract) {
        hostkey_method_ssh_rsa_dtor(session, abstract);
        *abstract = NULL;
    }

    /* 4 + 28 + 4 + 16 + 4 + 4 */
    if(hostkey_data_len < 60) {
        ssh2_deb((session, LIBSSH2_TRACE_ERROR, "host key length too short"));
        return -1;
    }

    buf.data = SSH2_UNCONST(hostkey_data);
    buf.dataptr = buf.data;
    buf.len = hostkey_data_len;

    if(ssh2_match_string(&buf, "ssh-rsa-cert-v01@openssh.com"))
        return -1;

    /* nonce - must be min of 16 bytes */
    if(ssh2_get_string(&buf, &nonce, &nonce_len) || nonce_len < 16)
        return -1;

    if(ssh2_get_string(&buf, &e, &e_len) ||
       ssh2_get_string(&buf, &n, &n_len))
        return -1;

    /*
     * we cannot check for eob here because certs
     * have more meta data we do not read
     */

    if(ssh2_rsa_new(&rsa, session, e, e_len, n, n_len,
                    NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0))
        return -1;

    *abstract = rsa;

    return 0;
}
#endif /* LIBSSH2_RSA_SHA1 || LIBSSH2_RSA_SHA2 */

#if LIBSSH2_RSA_SHA1
static const struct hostkey_method hostkey_method_ssh_rsa_cert = {
    "ssh-rsa-cert-v01@openssh.com",
    SSH2_SHA1_DIG_LEN,
    hostkey_method_ssh_rsa_init_cert,
    hostkey_method_ssh_rsa_initPEM,
    hostkey_method_ssh_rsa_sig_verify,
    hostkey_method_ssh_rsa_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_rsa_dtor,
};
#endif /* LIBSSH2_RSA_SHA1 */
#if LIBSSH2_RSA_SHA2
static const struct hostkey_method hostkey_method_ssh_rsa_sha2_256_cert = {
    "rsa-sha2-256-cert-v01@openssh.com",
    SSH2_SHA256_DIG_LEN,
    hostkey_method_ssh_rsa_init_cert,
    hostkey_method_ssh_rsa_initPEM,
    hostkey_method_ssh_rsa_sha2_256_sig_verify,
    hostkey_method_ssh_rsa_sha2_256_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_rsa_dtor,
};

static const struct hostkey_method hostkey_method_ssh_rsa_sha2_512_cert = {
    "rsa-sha2-512-cert-v01@openssh.com",
    SSH2_SHA512_DIG_LEN,
    hostkey_method_ssh_rsa_init_cert,
    hostkey_method_ssh_rsa_initPEM,
    hostkey_method_ssh_rsa_sha2_512_sig_verify,
    hostkey_method_ssh_rsa_sha2_512_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_rsa_dtor,
};
#endif /* LIBSSH2_RSA_SHA2 */
#endif /* LIBSSH2_RSA */

#if LIBSSH2_DSA
/* *********
 * ssh-dss *
 ********* */

/*
 * Shutdown the host key method
 */
static int hostkey_method_ssh_dss_dtor(LIBSSH2_SESSION *session,
                                       void **abstract)
{
    ssh2_dsa_ctx *dsa = (ssh2_dsa_ctx *)(*abstract);

    if(dsa)
        ssh2_dsa_free(dsa, session);

    *abstract = NULL;

    return 0;
}

/*
 * Initialize the server host key working area with p/q/g/y set
 */
static int hostkey_method_ssh_dss_init(LIBSSH2_SESSION *session,
                                       const unsigned char *hostkey_data,
                                       size_t hostkey_data_len,
                                       void **abstract)
{
    ssh2_dsa_ctx *dsa;
    unsigned char *p, *q, *g, *y;
    size_t p_len, q_len, g_len, y_len;
    struct string_buf buf;

    if(*abstract) {
        hostkey_method_ssh_dss_dtor(session, abstract);
        *abstract = NULL;
    }

    if(hostkey_data_len < 27) {
        ssh2_deb((session, LIBSSH2_TRACE_ERROR, "host key length too short"));
        return -1;
    }

    buf.data = SSH2_UNCONST(hostkey_data);
    buf.dataptr = buf.data;
    buf.len = hostkey_data_len;

    if(ssh2_match_string(&buf, "ssh-dss") ||
       ssh2_get_string(&buf, &p, &p_len) ||
       ssh2_get_string(&buf, &q, &q_len) ||
       ssh2_get_string(&buf, &g, &g_len) ||
       ssh2_get_string(&buf, &y, &y_len) ||
       !ssh2_eob(&buf))
        return -1;

    if(ssh2_dsa_new(&dsa, session, p, p_len, q, q_len, g, g_len, y, y_len,
                    NULL, 0))
        return -1;

    *abstract = dsa;

    return 0;
}

/*
 * Load a Private Key from a PEM file or blob
 */
static int hostkey_method_ssh_dss_initPEM(LIBSSH2_SESSION *session,
                                          const char *privkeyfile,
                                          const char *privkeyblob,
                                          size_t privkeyblob_len,
                                          const char *passphrase,
                                          void **abstract)
{
    ssh2_dsa_ctx *dsa;

    if(*abstract) {
        hostkey_method_ssh_dss_dtor(session, abstract);
        *abstract = NULL;
    }

    if(ssh2_dsa_new_priv(&dsa, session,
                         privkeyfile, privkeyblob, privkeyblob_len,
                         passphrase))
        return -1;

    *abstract = dsa;

    return 0;
}

/*
 * Verify signature created by remote
 */
static int hostkey_method_ssh_dss_sig_verify(LIBSSH2_SESSION *session,
                                             const unsigned char *sig,
                                             size_t sig_len,
                                             const unsigned char *m,
                                             size_t m_len, void **abstract)
{
    ssh2_dsa_ctx *dsa = (ssh2_dsa_ctx *)(*abstract);

    /* Skip past keyname_len(4) + keyname(7){"ssh-dss"} + signature_len(4) */
    if(sig_len != 55)
        return ssh2_err(session, LIBSSH2_ERROR_PROTO,
                        "Invalid DSS signature length");

    sig += 15;

    return ssh2_dsa_sha1_verify(dsa, session, sig, m, m_len);
}

/*
 * Construct a signature from an array of vectors
 */
static int hostkey_method_ssh_dss_signv(LIBSSH2_SESSION *session,
                                        unsigned char **signature,
                                        size_t *signature_len,
                                        int veccount,
                                        const struct iovec datavec[],
                                        void **abstract)
{
    ssh2_dsa_ctx *dsa = (ssh2_dsa_ctx *)(*abstract);

    int i;
    unsigned char hash[SSH2_SHA1_DIG_LEN];
    ssh2_hash_ctx ctx;

    *signature = SSH2_CALLOC(session, 2 * SSH2_SHA1_DIG_LEN);
    if(!*signature)
        goto cleanup;

    *signature_len = 2 * SSH2_SHA1_DIG_LEN;

    if(!ssh2_hash_init(&ctx, SSH2_SHA1_ALG))
        goto cleanup;
    for(i = 0; i < veccount; i++) {
        if(!ssh2_hash_update(&ctx, datavec[i].iov_base, datavec[i].iov_len)) {
            (void)ssh2_hash_final(&ctx, hash, sizeof(hash));
            goto cleanup;
        }
    }
    if(!ssh2_hash_final(&ctx, hash, sizeof(hash)))
        goto cleanup;

    if(ssh2_dsa_sha1_sign(dsa, session, hash, SSH2_SHA1_DIG_LEN, *signature))
        goto cleanup;

    return 0;

cleanup:

    if(*signature)
        SSH2_SAFEFREE(session, *signature);
    *signature_len = 0;

    return -1;
}

static const struct hostkey_method hostkey_method_ssh_dss = {
    "ssh-dss",
    SSH2_SHA1_DIG_LEN,
    hostkey_method_ssh_dss_init,
    hostkey_method_ssh_dss_initPEM,
    hostkey_method_ssh_dss_sig_verify,
    hostkey_method_ssh_dss_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_dss_dtor,
};
#endif /* LIBSSH2_DSA */

#if LIBSSH2_ECDSA

/* *****************************
 * ecdsa-sha2-nistp256/384/521 *
 ***************************** */

/*
 * Shutdown the host key by freeing EC_KEY context
 */
static int hostkey_method_ssh_ecdsa_dtor(LIBSSH2_SESSION *session,
                                         void **abstract)
{
    ssh2_ecdsa_ctx *ec_ctx = (ssh2_ecdsa_ctx *)(*abstract);

    if(ec_ctx)
        ssh2_ecdsa_free(ec_ctx, session);

    *abstract = NULL;

    return 0;
}

/*
 * Initialize the server host key working area with e/n pair
 */
static int hostkey_method_ssh_ecdsa_init(LIBSSH2_SESSION *session,
                                         const unsigned char *hostkey_data,
                                         size_t hostkey_data_len,
                                         void **abstract)
{
    ssh2_ecdsa_ctx *ec_ctx = NULL;
    char *type_str, *domain;
    unsigned char *public_key;
    size_t key_len, len;
    ssh2_curve_type curve;
    struct string_buf buf;

    if(abstract && *abstract) {
        hostkey_method_ssh_ecdsa_dtor(session, abstract);
        *abstract = NULL;
    }

    if(hostkey_data_len < 39) {
        ssh2_deb((session, LIBSSH2_TRACE_ERROR, "host key length too short"));
        return -1;
    }

    buf.data = SSH2_UNCONST(hostkey_data);
    buf.dataptr = buf.data;
    buf.len = hostkey_data_len;

    if(ssh2_get_chars(&buf, &type_str, &len))
        return -1;

    if(SSH2_IS_LITERAL(type_str, len, "ecdsa-sha2-nistp256"))
        curve = SSH2_EC_CURVE_NISTP256;
    else if(SSH2_IS_LITERAL(type_str, len, "ecdsa-sha2-nistp384"))
        curve = SSH2_EC_CURVE_NISTP384;
    else if(SSH2_IS_LITERAL(type_str, len, "ecdsa-sha2-nistp521"))
        curve = SSH2_EC_CURVE_NISTP521;
    else
        return -1;

    if(ssh2_get_chars(&buf, &domain, &len))
        return -1;

    if(curve == SSH2_EC_CURVE_NISTP256 &&
       !SSH2_IS_LITERAL(domain, len, "nistp256"))
        return -1;
    else if(curve == SSH2_EC_CURVE_NISTP384 &&
            !SSH2_IS_LITERAL(domain, len, "nistp384"))
        return -1;
    else if(curve == SSH2_EC_CURVE_NISTP521 &&
            !SSH2_IS_LITERAL(domain, len, "nistp521"))
        return -1;

    /* public key */
    if(ssh2_get_string(&buf, &public_key, &key_len))
        return -1;

    if(!ssh2_eob(&buf))
        return -1;

    if(ssh2_ecdsa_curve_name_with_octal_new(&ec_ctx, session, public_key,
                                            key_len, curve))
        return -1;

    if(abstract)
        *abstract = ec_ctx;

    return 0;
}

/*
 * Load a Private Key from a PEM file or blob
 */
static int hostkey_method_ssh_ecdsa_initPEM(LIBSSH2_SESSION *session,
                                            const char *privkeyfile,
                                            const char *privkeyblob,
                                            size_t privkeyblob_len,
                                            const char *passphrase,
                                            void **abstract)
{
    ssh2_ecdsa_ctx *ec_ctx = NULL;

    if(abstract && *abstract) {
        hostkey_method_ssh_ecdsa_dtor(session, abstract);
        *abstract = NULL;
    }

    if(ssh2_ecdsa_new_priv(&ec_ctx, session,
                           privkeyfile, privkeyblob, privkeyblob_len,
                           passphrase))
        return -1;

    if(abstract)
        *abstract = ec_ctx;

    return 0;
}

/*
 * Verify signature created by remote
 */
static int hostkey_method_ssh_ecdsa_sig_verify(LIBSSH2_SESSION *session,
                                               const unsigned char *sig,
                                               size_t sig_len,
                                               const unsigned char *m,
                                               size_t m_len, void **abstract)
{
    unsigned char *r, *s, *name;
    size_t r_len, s_len, name_len;
    uint32_t len;
    struct string_buf buf;
    ssh2_ecdsa_ctx *ec_ctx = (ssh2_ecdsa_ctx *)(*abstract);

    if(sig_len < 35)
        return -1;

    /* keyname_len(4) + keyname(19){"ecdsa-sha2-nistp256"} +
       signature_len(4) */
    buf.data = SSH2_UNCONST(sig);
    buf.dataptr = buf.data;
    buf.len = sig_len;

    if(ssh2_get_string(&buf, &name, &name_len) || name_len != 19)
        return -1;

    if(ssh2_get_u32(&buf, &len) != 0 || len < 8)
        return -1;

    if(ssh2_get_string(&buf, &r, &r_len))
        return -1;

    if(ssh2_get_string(&buf, &s, &s_len))
        return -1;

    return ssh2_ecdsa_verify(ec_ctx, session, r, r_len, s, s_len, m, m_len);
}

/*
 * Construct a signature from an array of vectors
 */
static int hostkey_method_ssh_ecdsa_signv(LIBSSH2_SESSION *session,
                                          unsigned char **signature,
                                          size_t *signature_len,
                                          int veccount,
                                          const struct iovec datavec[],
                                          void **abstract)
{
    ssh2_ecdsa_ctx *ec_ctx = (ssh2_ecdsa_ctx *)(*abstract);
    ssh2_curve_type curve = ssh2_ecdsa_get_curve_type(ec_ctx);
    unsigned char hash[MAX_SHA_DIGEST_LEN];
    ssh2_hash_ctx ctx;
    ssh2_hash_alg hash_alg;
    size_t hash_len;
    int i;

    if(curve == SSH2_EC_CURVE_NISTP256) {
        hash_alg = SSH2_SHA256_ALG;
        hash_len = SSH2_SHA256_DIG_LEN;
    }
    else if(curve == SSH2_EC_CURVE_NISTP384) {
        hash_alg = SSH2_SHA384_ALG;
        hash_len = SSH2_SHA384_DIG_LEN;
    }
    else if(curve == SSH2_EC_CURVE_NISTP521) {
        hash_alg = SSH2_SHA512_ALG;
        hash_len = SSH2_SHA512_DIG_LEN;
    }
    else
        return -1;

    if(!ssh2_hash_init(&ctx, hash_alg))
        return -1;

    for(i = 0; i < veccount; i++)
        if(!ssh2_hash_update(&ctx, datavec[i].iov_base, datavec[i].iov_len)) {
            (void)ssh2_hash_final(&ctx, hash, sizeof(hash));
            return -1;
        }

    if(!ssh2_hash_final(&ctx, hash, sizeof(hash)))
        return -1;

    return ssh2_ecdsa_sign(ec_ctx, session, hash, hash_len,
                           signature, signature_len);
}

static const struct hostkey_method hostkey_method_ecdsa_ssh_nistp256 = {
    "ecdsa-sha2-nistp256",
    SSH2_SHA256_DIG_LEN,
    hostkey_method_ssh_ecdsa_init,
    hostkey_method_ssh_ecdsa_initPEM,
    hostkey_method_ssh_ecdsa_sig_verify,
    hostkey_method_ssh_ecdsa_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_ecdsa_dtor,
};

static const struct hostkey_method hostkey_method_ecdsa_ssh_nistp384 = {
    "ecdsa-sha2-nistp384",
    SSH2_SHA384_DIG_LEN,
    hostkey_method_ssh_ecdsa_init,
    hostkey_method_ssh_ecdsa_initPEM,
    hostkey_method_ssh_ecdsa_sig_verify,
    hostkey_method_ssh_ecdsa_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_ecdsa_dtor,
};

static const struct hostkey_method hostkey_method_ecdsa_ssh_nistp521 = {
    "ecdsa-sha2-nistp521",
    SSH2_SHA512_DIG_LEN,
    hostkey_method_ssh_ecdsa_init,
    hostkey_method_ssh_ecdsa_initPEM,
    hostkey_method_ssh_ecdsa_sig_verify,
    hostkey_method_ssh_ecdsa_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_ecdsa_dtor,
};

/*
 * Initialize the server host key cert.
 *
 * OpenSSH certificate format (PROTOCOL.certkeys):
 *   string    "ecdsa-sha2-nistpXXX-cert-v01@openssh.com"
 *   string    nonce
 *   string    curve        (same as the plain key)
 *   string    public_key   (EC point, same as the plain key)
 *   <trailing cert metadata we do not read>
 *
 * The cert type string is the same as the negotiated method by definition,
 * so we skip it and the nonce, then reuse the plain curve-name + EC point
 * parsing. The existing sig_verify operates on the abstract (the inner
 * key ctx) and is reused verbatim.
 */
static int hostkey_method_ssh_ecdsa_init_cert(
    LIBSSH2_SESSION *session,
    const unsigned char *hostkey_data,
    size_t hostkey_data_len,
    void **abstract)
{
    ssh2_ecdsa_ctx *ec_ctx = NULL;
    char *domain, *type_str;
    unsigned char *public_key, *nonce;
    size_t key_len, domain_len, type_len, nonce_len;
    ssh2_curve_type curve;
    struct string_buf buf;

    if(abstract && *abstract) {
        hostkey_method_ssh_ecdsa_dtor(session, abstract);
        *abstract = NULL;
    }

    /* Minimum size for a nistp256 certificate with a 16-byte nonce. */
    if(hostkey_data_len < 145) {
        ssh2_deb((session, LIBSSH2_TRACE_ERROR, "host key length too short"));
        return -1;
    }

    buf.data = SSH2_UNCONST(hostkey_data);
    buf.dataptr = buf.data;
    buf.len = hostkey_data_len;

    if(ssh2_get_chars(&buf, &type_str, &type_len))
        return -1;

    /* cert type string must match the negotiated host key method, which is
       missing when libssh2_verify_with_publickey is given a certificate on a
       session without a handshake */
    if(!session->hostkey || type_len != strlen(session->hostkey->name) ||
       strncmp(type_str, session->hostkey->name, type_len))
        return -1;

    if(SSH2_IS_LITERAL(type_str, type_len,
                       "ecdsa-sha2-nistp256-cert-v01@openssh.com"))
        curve = SSH2_EC_CURVE_NISTP256;
    else if(SSH2_IS_LITERAL(type_str, type_len,
                            "ecdsa-sha2-nistp384-cert-v01@openssh.com"))
        curve = SSH2_EC_CURVE_NISTP384;
    else if(SSH2_IS_LITERAL(type_str, type_len,
                            "ecdsa-sha2-nistp521-cert-v01@openssh.com"))
        curve = SSH2_EC_CURVE_NISTP521;
    else
        return -1;

    /* nonce - must be min of 16 bytes */
    if(ssh2_get_string(&buf, &nonce, &nonce_len) || nonce_len < 16)
        return -1;

    /* inner public key: curve name */
    if(ssh2_get_chars(&buf, &domain, &domain_len))
        return -1;

    if((curve == SSH2_EC_CURVE_NISTP256 &&
        !SSH2_IS_LITERAL(domain, domain_len, "nistp256")) ||
       (curve == SSH2_EC_CURVE_NISTP384 &&
        !SSH2_IS_LITERAL(domain, domain_len, "nistp384")) ||
       (curve == SSH2_EC_CURVE_NISTP521 &&
        !SSH2_IS_LITERAL(domain, domain_len, "nistp521")))
        return -1;

    /* inner public key: EC point */
    if(ssh2_get_string(&buf, &public_key, &key_len))
        return -1;

    /*
     * we cannot check for eob here because certs
     * have more meta data we do not read
     */

    if(ssh2_ecdsa_curve_name_with_octal_new(&ec_ctx, session, public_key,
                                            key_len, curve))
        return -1;

    if(abstract)
        *abstract = ec_ctx;

    return 0;
}

static const struct hostkey_method hostkey_method_ecdsa_ssh_nistp256_cert = {
    "ecdsa-sha2-nistp256-cert-v01@openssh.com",
    SSH2_SHA256_DIG_LEN,
    hostkey_method_ssh_ecdsa_init_cert,
    hostkey_method_ssh_ecdsa_initPEM,
    hostkey_method_ssh_ecdsa_sig_verify,
    hostkey_method_ssh_ecdsa_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_ecdsa_dtor,
};

static const struct hostkey_method hostkey_method_ecdsa_ssh_nistp384_cert = {
    "ecdsa-sha2-nistp384-cert-v01@openssh.com",
    SSH2_SHA384_DIG_LEN,
    hostkey_method_ssh_ecdsa_init_cert,
    hostkey_method_ssh_ecdsa_initPEM,
    hostkey_method_ssh_ecdsa_sig_verify,
    hostkey_method_ssh_ecdsa_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_ecdsa_dtor,
};

static const struct hostkey_method hostkey_method_ecdsa_ssh_nistp521_cert = {
    "ecdsa-sha2-nistp521-cert-v01@openssh.com",
    SSH2_SHA512_DIG_LEN,
    hostkey_method_ssh_ecdsa_init_cert,
    hostkey_method_ssh_ecdsa_initPEM,
    hostkey_method_ssh_ecdsa_sig_verify,
    hostkey_method_ssh_ecdsa_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_ecdsa_dtor,
};

#endif /* LIBSSH2_ECDSA */

#if LIBSSH2_ED25519

/* *********
 * ed25519 *
 ********* */

/*
 * Shutdown the host key by freeing key context
 */
static int hostkey_method_ssh_ed25519_dtor(LIBSSH2_SESSION *session,
                                           void **abstract)
{
    ssh2_ed25519_ctx *ed_ctx = (ssh2_ed25519_ctx *)(*abstract);

    if(ed_ctx)
        ssh2_ed25519_free(ed_ctx, session);

    *abstract = NULL;

    return 0;
}

/*
 * Initialize the server host key working area with e/n pair
 */
static int hostkey_method_ssh_ed25519_init(LIBSSH2_SESSION *session,
                                           const unsigned char *hostkey_data,
                                           size_t hostkey_data_len,
                                           void **abstract)
{
    size_t key_len;
    unsigned char *key;
    ssh2_ed25519_ctx *ed_ctx = NULL;
    struct string_buf buf;

    if(*abstract) {
        hostkey_method_ssh_ed25519_dtor(session, abstract);
        *abstract = NULL;
    }

    if(hostkey_data_len < 19) {
        ssh2_deb((session, LIBSSH2_TRACE_ERROR, "host key length too short"));
        return -1;
    }

    buf.data = SSH2_UNCONST(hostkey_data);
    buf.dataptr = buf.data;
    buf.len = hostkey_data_len;

    if(ssh2_match_string(&buf, "ssh-ed25519"))
        return -1;

    /* public key */
    if(ssh2_get_string(&buf, &key, &key_len))
        return -1;

    if(!ssh2_eob(&buf))
        return -1;

    if(ssh2_ed25519_new_public(&ed_ctx, session, key, key_len) != 0)
        return -1;

    *abstract = ed_ctx;

    return 0;
}

/*
 * Initialize the server host key cert
 */
static int hostkey_method_ssh_ed25519_init_cert(
    LIBSSH2_SESSION *session,
    const unsigned char *hostkey_data,
    size_t hostkey_data_len,
    void **abstract)
{
    size_t key_len, nonce_len;
    unsigned char *key;
    ssh2_ed25519_ctx *ed_ctx = NULL;
    struct string_buf buf;
    unsigned char *nonce;

    if(*abstract) {
        hostkey_method_ssh_ed25519_dtor(session, abstract);
        *abstract = NULL;
    }

    /* 4 + 32 + 4 + 16 + 4 */
    if(hostkey_data_len < 60) {
        ssh2_deb((session, LIBSSH2_TRACE_ERROR, "host key length too short"));
        return -1;
    }

    buf.data = SSH2_UNCONST(hostkey_data);
    buf.dataptr = buf.data;
    buf.len = hostkey_data_len;

    if(ssh2_match_string(&buf, "ssh-ed25519-cert-v01@openssh.com"))
        return -1;

    /* nonce - must be min of 16 bytes */
    if(ssh2_get_string(&buf, &nonce, &nonce_len) || nonce_len < 16)
        return -1;

    /* public key */
    if(ssh2_get_string(&buf, &key, &key_len))
        return -1;

    /*
     * we cannot check for eob here because certs
     * have more meta data we do not read
     */

    if(ssh2_ed25519_new_public(&ed_ctx, session, key, key_len) != 0)
        return -1;

    *abstract = ed_ctx;

    return 0;
}

/*
 * Load a Private Key from a PEM file or blob
 */
static int hostkey_method_ssh_ed25519_initPEM(LIBSSH2_SESSION *session,
                                              const char *privkeyfile,
                                              const char *privkeyblob,
                                              size_t privkeyblob_len,
                                              const char *passphrase,
                                              void **abstract)
{
    ssh2_ed25519_ctx *ed_ctx = NULL;

    if(*abstract) {
        hostkey_method_ssh_ed25519_dtor(session, abstract);
        *abstract = NULL;
    }

    if(ssh2_ed25519_new_priv(&ed_ctx, session,
                             privkeyfile, privkeyblob, privkeyblob_len,
                             passphrase))
        return -1;

    *abstract = ed_ctx;

    return 0;
}

/*
 * Verify signature created by remote
 */
static int hostkey_method_ssh_ed25519_sig_verify(LIBSSH2_SESSION *session,
                                                 const unsigned char *sig,
                                                 size_t sig_len,
                                                 const unsigned char *m,
                                                 size_t m_len, void **abstract)
{
    ssh2_ed25519_ctx *ed_ctx = (ssh2_ed25519_ctx *)(*abstract);
    (void)session;

    /* Skip past keyname_len(4) + keyname(11){"ssh-ed25519"} +
       signature_len(4) */
    if(sig_len <= 19)
        return -1;

    sig += 19;
    sig_len -= 19;

    if(sig_len != SSH2_ED25519_SIG_LEN)
        return -1;

    return ssh2_ed25519_verify(ed_ctx, session, sig, sig_len, m, m_len);
}

/*
 * Construct a signature from an array of vectors
 */
static int hostkey_method_ssh_ed25519_signv(LIBSSH2_SESSION *session,
                                            unsigned char **signature,
                                            size_t *signature_len,
                                            int veccount,
                                            const struct iovec datavec[],
                                            void **abstract)
{
    ssh2_ed25519_ctx *ed_ctx = (ssh2_ed25519_ctx *)(*abstract);

    if(veccount != 1)
        return -1;

    return ssh2_ed25519_sign(ed_ctx, session, signature, signature_len,
                             (const uint8_t *)datavec[0].iov_base,
                             datavec[0].iov_len);
}

static const struct hostkey_method hostkey_method_ssh_ed25519 = {
    "ssh-ed25519",
    SSH2_SHA256_DIG_LEN,
    hostkey_method_ssh_ed25519_init,
    hostkey_method_ssh_ed25519_initPEM,
    hostkey_method_ssh_ed25519_sig_verify,
    hostkey_method_ssh_ed25519_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_ed25519_dtor,
};

static const struct hostkey_method hostkey_method_ssh_ed25519_cert = {
    "ssh-ed25519-cert-v01@openssh.com",
    SSH2_SHA256_DIG_LEN,
    hostkey_method_ssh_ed25519_init_cert,
    hostkey_method_ssh_ed25519_initPEM,
    hostkey_method_ssh_ed25519_sig_verify,
    hostkey_method_ssh_ed25519_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_ed25519_dtor,
};

#endif /* LIBSSH2_ED25519 */

#if LIBSSH2_MLDSA && LIBSSH2_ED25519
/* ***********************************************************
 * ssh-mldsa44-ed25519: OpenSSH 10.6's composite post-quantum host key
 * (draft-miller-sshm-composite-sigs-01). The public key is the raw
 * ML-DSA-44 key followed by the Ed25519 key, the signature the ML-DSA-44
 * signature followed by the Ed25519 signature, and both halves sign
 *
 *   M' = Prefix || Label || len(ctx) || ctx || SHA512(M)
 *
 * with an empty ctx in SSH, ML-DSA in pure mode with Label as its FIPS 204
 * context string, and Ed25519 over M' directly. Host keys are verified;
 * user keys from OpenSSH key files sign, as do their certificates of type
 * ssh-mldsa44-ed25519-cert.
 *********************************************************** */

#define MLDSA44_ED25519_NAME "ssh-mldsa44-ed25519"
#define MLDSA44_ED25519_PUBLIC_KEY_LEN \
    (SSH2_MLDSA44_PUBLIC_KEY_LEN + SSH2_ED25519_KEY_LEN)
#define MLDSA44_ED25519_SIG_LEN \
    (SSH2_MLDSA44_SIG_LEN + SSH2_ED25519_SIG_LEN)
#define COMPOSITE_PREFIX "CompositeAlgorithmSignatures2025"
#define MLDSA44_ED25519_LABEL "COMPSIG-MLDSA44-Ed25519-SHA512"
/* M' with its one byte length of the empty context */
#define MLDSA44_ED25519_MESSAGE_LEN \
    (sizeof(COMPOSITE_PREFIX) - 1 + sizeof(MLDSA44_ED25519_LABEL) - 1 + 1 + \
     SSH2_SHA512_DIG_LEN)

/* a public key for verifying, from init, or a private key for signing, from
   initPEM */
struct mldsa44_ed25519_key {
    unsigned char mldsa_public_key[SSH2_MLDSA44_PUBLIC_KEY_LEN];
    ssh2_ed25519_ctx *ed25519;
    ssh2_mldsa44_ed25519_ctx *private_key;
};

/* M' = Prefix || Label || len(ctx) = 0 || SHA512(M), M being the vectors in
   turn */
static int mldsa44_ed25519_message(
    int veccount, const struct iovec datavec[],
    unsigned char m_prime[MLDSA44_ED25519_MESSAGE_LEN])
{
    ssh2_hash_ctx ctx;
    unsigned char *p = m_prime;
    int i, ok;

    memcpy(p, COMPOSITE_PREFIX, sizeof(COMPOSITE_PREFIX) - 1);
    p += sizeof(COMPOSITE_PREFIX) - 1;
    memcpy(p, MLDSA44_ED25519_LABEL, sizeof(MLDSA44_ED25519_LABEL) - 1);
    p += sizeof(MLDSA44_ED25519_LABEL) - 1;
    *(p++) = 0; /* length of the empty context */

    if(!ssh2_hash_init(&ctx, SSH2_SHA512_ALG))
        return -1;
    ok = 1;
    for(i = 0; i < veccount; i++)
        ok &= ssh2_hash_update(&ctx, datavec[i].iov_base,
                               datavec[i].iov_len);
    /* final also frees the context */
    ok &= ssh2_hash_final(&ctx, p, SSH2_SHA512_DIG_LEN);
    return ok ? 0 : -1;
}

/*
 * Free the key
 */
static int hostkey_method_ssh_mldsa44_ed25519_dtor(LIBSSH2_SESSION *session,
                                                   void **abstract)
{
    struct mldsa44_ed25519_key *k = (struct mldsa44_ed25519_key *)(*abstract);

    if(k) {
        if(k->ed25519)
            ssh2_ed25519_free(k->ed25519, session);
        ssh2_mldsa44_ed25519_free(k->private_key, session);
        SSH2_FREE(session, k);
    }

    *abstract = NULL;

    return 0;
}

/*
 * Initialize from the key blob: string name, string (ML-DSA-44 || Ed25519)
 */
static int hostkey_method_ssh_mldsa44_ed25519_init(
    LIBSSH2_SESSION *session,
    const unsigned char *hostkey_data, size_t hostkey_data_len,
    void **abstract)
{
    struct string_buf buf;
    unsigned char *key;
    size_t key_len;
    struct mldsa44_ed25519_key *k;

    if(*abstract)
        hostkey_method_ssh_mldsa44_ed25519_dtor(session, abstract);

    buf.data = SSH2_UNCONST(hostkey_data);
    buf.dataptr = buf.data;
    buf.len = hostkey_data_len;

    if(ssh2_match_string(&buf, MLDSA44_ED25519_NAME))
        return -1;

    if(ssh2_get_string(&buf, &key, &key_len) ||
       key_len != MLDSA44_ED25519_PUBLIC_KEY_LEN) {
        ssh2_deb((session, LIBSSH2_TRACE_ERROR,
                  "ssh-mldsa44-ed25519 host key has wrong length"));
        return -1;
    }

    if(!ssh2_eob(&buf))
        return -1;

    k = SSH2_CALLOC(session, sizeof(*k));
    if(!k)
        return -1;

    memcpy(k->mldsa_public_key, key, SSH2_MLDSA44_PUBLIC_KEY_LEN);
    if(ssh2_ed25519_new_public(&k->ed25519, session,
                               key + SSH2_MLDSA44_PUBLIC_KEY_LEN,
                               SSH2_ED25519_KEY_LEN)) {
        SSH2_FREE(session, k);
        return -1;
    }

    *abstract = k;

    return 0;
}

/*
 * Load a private key from an OpenSSH key file or blob
 */
static int hostkey_method_ssh_mldsa44_ed25519_initPEM(
    LIBSSH2_SESSION *session,
    const char *privkeyfile,
    const char *privkeyblob, size_t privkeyblob_len,
    const char *passphrase, void **abstract)
{
    struct mldsa44_ed25519_key *k;

    if(*abstract)
        hostkey_method_ssh_mldsa44_ed25519_dtor(session, abstract);

    k = SSH2_CALLOC(session, sizeof(*k));
    if(!k)
        return -1;

    if(ssh2_mldsa44_ed25519_new_priv(&k->private_key, session,
                                     privkeyfile,
                                     privkeyblob, privkeyblob_len,
                                     passphrase)) {
        SSH2_FREE(session, k);
        return -1;
    }

    *abstract = k;

    return 0;
}

/*
 * Verify the signature blob, string name, string (ML-DSA-44 || Ed25519),
 * over m; both halves must verify
 */
static int hostkey_method_ssh_mldsa44_ed25519_sig_verify(
    LIBSSH2_SESSION *session,
    const unsigned char *sig, size_t sig_len,
    const unsigned char *m, size_t m_len, void **abstract)
{
    struct mldsa44_ed25519_key *k = (struct mldsa44_ed25519_key *)(*abstract);
    struct string_buf buf;
    unsigned char *sigdata;
    size_t sigdata_len;
    unsigned char m_prime[MLDSA44_ED25519_MESSAGE_LEN];
    struct iovec datavec;

    /* verifying takes a public key from init */
    if(!k || !k->ed25519)
        return -1;

    buf.data = SSH2_UNCONST(sig);
    buf.dataptr = buf.data;
    buf.len = sig_len;

    if(ssh2_match_string(&buf, MLDSA44_ED25519_NAME))
        return -1;

    if(ssh2_get_string(&buf, &sigdata, &sigdata_len) ||
       sigdata_len != MLDSA44_ED25519_SIG_LEN)
        return -1;

    if(!ssh2_eob(&buf))
        return -1;

    ssh2_prepare_iovec(&datavec, 1);
    datavec.iov_base = SSH2_UNCONST(m);
    datavec.iov_len = m_len;
    if(mldsa44_ed25519_message(1, &datavec, m_prime))
        return -1;

    if(ssh2_mldsa44_verify(k->mldsa_public_key,
                           sigdata, SSH2_MLDSA44_SIG_LEN,
                           m_prime, sizeof(m_prime),
                           (const unsigned char *)MLDSA44_ED25519_LABEL,
                           sizeof(MLDSA44_ED25519_LABEL) - 1))
        return -1;

    if(ssh2_ed25519_verify(k->ed25519, session,
                           sigdata + SSH2_MLDSA44_SIG_LEN,
                           SSH2_ED25519_SIG_LEN,
                           m_prime, sizeof(m_prime)))
        return -1;

    return 0;
}

/*
 * Sign the vectors in turn; the signature is the 2484 byte composite,
 * ML-DSA-44 followed by Ed25519, which the caller wraps with the name
 */
static int hostkey_method_ssh_mldsa44_ed25519_signv(
    LIBSSH2_SESSION *session,
    unsigned char **signature, size_t *signature_len,
    int veccount, const struct iovec datavec[], void **abstract)
{
    struct mldsa44_ed25519_key *k = (struct mldsa44_ed25519_key *)(*abstract);
    unsigned char m_prime[MLDSA44_ED25519_MESSAGE_LEN];
    unsigned char *sig;

    if(!k || !k->private_key)
        return -1;

    if(mldsa44_ed25519_message(veccount, datavec, m_prime))
        return -1;

    sig = SSH2_ALLOC(session, MLDSA44_ED25519_SIG_LEN);
    if(!sig)
        return -1;

    if(ssh2_mldsa44_ed25519_sign(k->private_key, m_prime, sizeof(m_prime),
                                 (const unsigned char *)MLDSA44_ED25519_LABEL,
                                 sizeof(MLDSA44_ED25519_LABEL) - 1, sig)) {
        SSH2_FREE(session, sig);
        return -1;
    }

    *signature = sig;
    *signature_len = MLDSA44_ED25519_SIG_LEN;

    return 0;
}

static const struct hostkey_method hostkey_method_ssh_mldsa44_ed25519 = {
    MLDSA44_ED25519_NAME,
    SSH2_SHA512_DIG_LEN,
    hostkey_method_ssh_mldsa44_ed25519_init,
    hostkey_method_ssh_mldsa44_ed25519_initPEM,
    hostkey_method_ssh_mldsa44_ed25519_sig_verify,
    hostkey_method_ssh_mldsa44_ed25519_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_mldsa44_ed25519_dtor,
};

/* a user certificate for the key signs with the key, as for
   ssh-ed25519-cert-v01@openssh.com; OpenSSH names it without the
   -v01@openssh.com the other certificate types have */
static const struct hostkey_method hostkey_method_ssh_mldsa44_ed25519_cert = {
    MLDSA44_ED25519_NAME "-cert",
    SSH2_SHA512_DIG_LEN,
    hostkey_method_ssh_mldsa44_ed25519_init,
    hostkey_method_ssh_mldsa44_ed25519_initPEM,
    hostkey_method_ssh_mldsa44_ed25519_sig_verify,
    hostkey_method_ssh_mldsa44_ed25519_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_mldsa44_ed25519_dtor,
};
#endif /* LIBSSH2_MLDSA && LIBSSH2_ED25519 */

/*
 * This fork keeps the order it had before upstream changed to that of OpenSSH.
 * The order decides which of its keys a server presents, and applications that
 * know a server by one key would find another
 */
static const struct hostkey_method *hostkey_methods[] = {
#if LIBSSH2_ECDSA
    &hostkey_method_ecdsa_ssh_nistp256,
    &hostkey_method_ecdsa_ssh_nistp384,
    &hostkey_method_ecdsa_ssh_nistp521,
    &hostkey_method_ecdsa_ssh_nistp256_cert,
    &hostkey_method_ecdsa_ssh_nistp384_cert,
    &hostkey_method_ecdsa_ssh_nistp521_cert,
#endif
#if LIBSSH2_ED25519
    &hostkey_method_ssh_ed25519,
    &hostkey_method_ssh_ed25519_cert,
#endif
#if LIBSSH2_RSA
#if LIBSSH2_RSA_SHA2
    &hostkey_method_ssh_rsa_sha2_512,
    &hostkey_method_ssh_rsa_sha2_256,
    &hostkey_method_ssh_rsa_sha2_512_cert,
    &hostkey_method_ssh_rsa_sha2_256_cert,
#endif /* LIBSSH2_RSA_SHA2 */
#if LIBSSH2_RSA_SHA1
    &hostkey_method_ssh_rsa,
    &hostkey_method_ssh_rsa_cert,
#endif /* LIBSSH2_RSA_SHA1 */
#endif /* LIBSSH2_RSA */
#if LIBSSH2_DSA
    &hostkey_method_ssh_dss,
#endif /* LIBSSH2_DSA */
#if LIBSSH2_MLDSA && LIBSSH2_ED25519
    /* last, like OpenSSH 10.6: used when the app asks for it or when the
       server has no other host key, so stored fingerprints stay valid */
    &hostkey_method_ssh_mldsa44_ed25519,
    &hostkey_method_ssh_mldsa44_ed25519_cert,
#endif
    NULL
};

const struct hostkey_method **ssh2_hostkey_methods(void)
{
    return hostkey_methods;
}

/*
 * Returns hash signature
 * Returned buffer should NOT be freed
 * Length of buffer is determined by hash type
 * i.e. MD5 == 16, SHA1 == 20, SHA256 == 32
 */
const char *libssh2_hostkey_hash(LIBSSH2_SESSION *session, int hash_type)
{
    if(!session)
        return NULL;

    switch(hash_type) {
#if LIBSSH2_MD5
    case LIBSSH2_HOSTKEY_HASH_MD5:
        return session->server_hostkey_md5_valid
            ? (char *)session->server_hostkey_md5 : NULL;
#endif /* LIBSSH2_MD5 */
    case LIBSSH2_HOSTKEY_HASH_SHA1:
        return session->server_hostkey_sha1_valid
            ? (char *)session->server_hostkey_sha1 : NULL;
    case LIBSSH2_HOSTKEY_HASH_SHA256:
        return session->server_hostkey_sha256_valid
            ? (char *)session->server_hostkey_sha256 : NULL;
    default:
        return NULL;
    }
}

static int hostkey_type(const unsigned char *hostkey, size_t len)
{
    static const unsigned char rsa[] = {
        0, 0, 0, 0x07, 's', 's', 'h', '-', 'r', 's', 'a'
    };
#if LIBSSH2_DSA && !defined(LIBSSH2_NO_DEPRECATED)
    static const unsigned char dss[] = {
        0, 0, 0, 0x07, 's', 's', 'h', '-', 'd', 's', 's'
    };
#endif
    static const unsigned char ecdsa_256[] = {
        0, 0, 0, 0x13, 'e', 'c', 'd', 's', 'a', '-', 's', 'h', 'a', '2', '-',
        'n', 'i', 's', 't', 'p', '2', '5', '6'
    };
    static const unsigned char ecdsa_384[] = {
        0, 0, 0, 0x13, 'e', 'c', 'd', 's', 'a', '-', 's', 'h', 'a', '2', '-',
        'n', 'i', 's', 't', 'p', '3', '8', '4'
    };
    static const unsigned char ecdsa_521[] = {
        0, 0, 0, 0x13, 'e', 'c', 'd', 's', 'a', '-', 's', 'h', 'a', '2', '-',
        'n', 'i', 's', 't', 'p', '5', '2', '1'
    };
    static const unsigned char ed25519[] = {
        0, 0, 0, 0x0b, 's', 's', 'h', '-', 'e', 'd', '2', '5', '5', '1', '9'
    };
    static const unsigned char mldsa44_ed25519[] = {
        0, 0, 0, 0x13, 's', 's', 'h', '-', 'm', 'l', 'd', 's', 'a', '4', '4',
        '-', 'e', 'd', '2', '5', '5', '1', '9'
    };

    if(len < 11)
        return LIBSSH2_HOSTKEY_TYPE_UNKNOWN;

    if(!memcmp(rsa, hostkey, 11))
        return LIBSSH2_HOSTKEY_TYPE_RSA;

#if LIBSSH2_DSA && !defined(LIBSSH2_NO_DEPRECATED)
    if(!memcmp(dss, hostkey, 11))
        return LIBSSH2_HOSTKEY_TYPE_DSS;
#endif

    if(len < 15)
        return LIBSSH2_HOSTKEY_TYPE_UNKNOWN;

    if(!memcmp(ed25519, hostkey, 15))
        return LIBSSH2_HOSTKEY_TYPE_ED25519;

    if(len < 23)
        return LIBSSH2_HOSTKEY_TYPE_UNKNOWN;

    if(!memcmp(ecdsa_256, hostkey, 23))
        return LIBSSH2_HOSTKEY_TYPE_ECDSA_256;

    if(!memcmp(ecdsa_384, hostkey, 23))
        return LIBSSH2_HOSTKEY_TYPE_ECDSA_384;

    if(!memcmp(ecdsa_521, hostkey, 23))
        return LIBSSH2_HOSTKEY_TYPE_ECDSA_521;

    if(!memcmp(mldsa44_ed25519, hostkey, 23))
        return LIBSSH2_HOSTKEY_TYPE_MLDSA44_ED25519;

    return LIBSSH2_HOSTKEY_TYPE_UNKNOWN;
}

/*
 * Returns the server key and length.
 */
const char *libssh2_session_hostkey(LIBSSH2_SESSION *session, size_t *len,
                                    int *type)
{
    if(!session)
        return NULL;

    if(session->server_hostkey_len) {
        if(len)
            *len = session->server_hostkey_len;
        if(type)
            *type = hostkey_type(session->server_hostkey,
                                 session->server_hostkey_len);
        return (char *)session->server_hostkey;
    }

    if(len)
        *len = 0;
    if(type)
        *type = LIBSSH2_HOSTKEY_TYPE_UNKNOWN;

    return NULL;
}

/*
 * One of the host keys the server announced with OpenSSH's
 * hostkeys-00@openssh.com global request, which sshd sends right after
 * authentication and libssh2 reads with the next packets, for example while
 * opening the first channel. Returns 0 with the key blob at index, valid until
 * the session is freed, and 1 when there is no key at index or the server
 * announced none. A second announcement is ignored, so the blobs stay as they
 * were; sshd sends one and OpenSSH's client ends the connection on another.
 */
int libssh2_session_hostkey_offered(LIBSSH2_SESSION *session, size_t index,
                                    const char **key, size_t *key_len,
                                    int *type)
{
    struct string_buf buf;
    unsigned char *blob;
    size_t blob_len;
    size_t i;

    if(!session || !key || !key_len)
        return LIBSSH2_ERROR_BAD_USE;

    buf.data = session->hostkeys_offered;
    buf.dataptr = buf.data;
    buf.len = session->hostkeys_offered_len;

    for(i = 0; buf.data; i++) {
        if(ssh2_get_string(&buf, &blob, &blob_len))
            break;
        if(i == index) {
            *key = (const char *)blob;
            *key_len = blob_len;
            if(type)
                *type = hostkey_type(blob, blob_len);
            return 0;
        }
    }

    return 1;
}

/* the host key method whose name is the string a blob starts with */
static const struct hostkey_method *hostkey_method_for_blob(
    const unsigned char *blob, size_t blob_len)
{
    const struct hostkey_method **method;
    size_t name_len;

    if(blob_len < 4)
        return NULL;
    name_len = ssh2_ntohu32(blob);
    if(name_len > blob_len - 4)
        return NULL;

    for(method = hostkey_methods; *method; method++) {
        if(strlen((*method)->name) == name_len &&
           !memcmp((*method)->name, blob + 4, name_len))
            return *method;
    }

    return NULL;
}

/* drops replies to earlier global requests still queued, such as the
   failures OpenSSH answers keepalive@openssh.com with, so the reply read next
   is the one to this request */
static void hostkey_drop_global_replies(LIBSSH2_SESSION *session)
{
    struct packet *packet = ssh2_list_first(&session->packets);

    while(packet) {
        struct packet *next = ssh2_list_next(&packet->node);
        if(packet->data_len >= 1 &&
           (packet->data[0] == SSH_MSG_REQUEST_SUCCESS ||
            packet->data[0] == SSH_MSG_REQUEST_FAILURE)) {
            ssh2_list_remove(&packet->node);
            SSH2_FREE(session, packet->data);
            SSH2_FREE(session, packet);
        }
        packet = next;
    }
}

/* whether a key was already sent in a hostkeys-prove request on this
   connection; sshd's monitor ends the connection on a second request */
static int hostkey_already_proven(LIBSSH2_SESSION *session,
                                  const unsigned char *key, size_t key_len)
{
    struct string_buf buf;
    unsigned char *blob;
    size_t blob_len;

    buf.data = session->hostkeys_proven;
    buf.dataptr = buf.data;
    buf.len = session->hostkeys_proven_len;

    while(buf.data && !ssh2_get_string(&buf, &blob, &blob_len)) {
        if(blob_len == key_len && !memcmp(blob, key, key_len))
            return 1;
    }

    return 0;
}

static int hostkey_note_proven(LIBSSH2_SESSION *session,
                               const unsigned char *key, size_t key_len)
{
    size_t len = session->hostkeys_proven_len + 4 + key_len;
    unsigned char *list = session->hostkeys_proven ?
        SSH2_REALLOC(session, session->hostkeys_proven, len) :
        SSH2_ALLOC(session, len);
    unsigned char *s;

    if(!list)
        return -1;
    s = list + session->hostkeys_proven_len;
    ssh2_store_str(&s, key, key_len);
    session->hostkeys_proven = list;
    session->hostkeys_proven_len = len;

    return 0;
}

/* ends the proof in progress: forgets its request and its copy of the key */
static void hostkey_prove_reset(LIBSSH2_SESSION *session)
{
    if(session->hkprove_packet)
        SSH2_SAFEFREE(session, session->hkprove_packet);
    if(session->hkprove_key)
        SSH2_SAFEFREE(session, session->hkprove_key);
    session->hkprove_key_len = 0;
    session->hkprove_method = NULL;
    session->hkprove_state = ssh2_NB_state_idle;
}

/* checks the reply to a hostkeys-prove request: a signature over string
   request, string session_id, string key. sshd signs an RSA key's proof with
   the signature type negotiated for the session when that was RSA, and
   otherwise with its default for RSA keys, so the signature says which. That
   is safe for SHA-1 too, as it signs data bound to this session */
static int hostkey_check_proof(LIBSSH2_SESSION *session,
                               const char *request, size_t request_len,
                               unsigned char *data, size_t data_len)
{
    const struct hostkey_method *method = session->hkprove_method;
    const unsigned char *key = session->hkprove_key;
    size_t key_len = session->hkprove_key_len;
    struct string_buf buf;
    unsigned char *sig;
    size_t sig_len;
    unsigned char *signed_data, *s;
    size_t signed_len;
    void *abstract = NULL;
    int verified;

    if(data_len < 1 || data[0] != SSH_MSG_REQUEST_SUCCESS)
        return ssh2_err(session, LIBSSH2_ERROR_REQUEST_DENIED,
                        "Server did not prove it holds the host key");

    buf.data = data;
    buf.dataptr = data + 1;
    buf.len = data_len;
    if(ssh2_get_string(&buf, &sig, &sig_len) || !ssh2_eob(&buf))
        return ssh2_err(session, LIBSSH2_ERROR_PROTO,
                        "Malformed hostkeys-prove reply");

    if(!strcmp(method->name, "ssh-rsa")) {
        method = hostkey_method_for_blob(sig, sig_len);
        if(!method || (strcmp(method->name, "rsa-sha2-512") &&
                       strcmp(method->name, "rsa-sha2-256") &&
                       strcmp(method->name, "ssh-rsa")))
            return ssh2_err(session, LIBSSH2_ERROR_HOSTKEY_SIGN,
                            "Host key proof has an unknown RSA signature "
                            "type");
        ssh2_deb((session, LIBSSH2_TRACE_KEX,
                  "RSA host key proof signed with %s", method->name));
    }
    else if(hostkey_method_for_blob(sig, sig_len) != method)
        return ssh2_err(session, LIBSSH2_ERROR_HOSTKEY_SIGN,
                        "Host key proof has a signature of another type");

    signed_len = 4 + request_len + 4 + session->session_id_len + 4 + key_len;
    s = signed_data = SSH2_ALLOC(session, signed_len);
    if(!signed_data)
        return ssh2_err(session, LIBSSH2_ERROR_ALLOC,
                        "Unable to allocate memory for hostkeys-prove check");
    ssh2_store_str(&s, request, request_len);
    ssh2_store_str(&s, session->session_id, session->session_id_len);
    ssh2_store_str(&s, key, key_len);

    verified = method->init(session, key, key_len, &abstract) == 0 &&
               method->sig_verify(session, sig, sig_len, signed_data,
                                  signed_len, &abstract) == 0;
    if(abstract && method->dtor)
        method->dtor(session, &abstract);
    SSH2_FREE(session, signed_data);

    return verified ? 0 : ssh2_err(session, LIBSSH2_ERROR_HOSTKEY_SIGN,
                                   "Host key proof does not verify");
}

/*
 * Sends hostkeys-prove-00@openssh.com for one announced key and verifies the
 * server's signature, as OpenSSH's client_global_hostkeys_prove_confirm does.
 * DSA keys are refused, and certificates are never announced.
 */
static int hostkey_prove(LIBSSH2_SESSION *session, const unsigned char *key,
                         size_t key_len)
{
    static const unsigned char reply_codes[3] =
        { SSH_MSG_REQUEST_SUCCESS, SSH_MSG_REQUEST_FAILURE, 0 };
    static const char request[] = "hostkeys-prove-00@openssh.com";
    int rc;

    /* a call that continues a proof must not take its result for another key */
    if(session->hkprove_state != ssh2_NB_state_idle &&
       (key_len != session->hkprove_key_len ||
        memcmp(key, session->hkprove_key, key_len)))
        return ssh2_err(session, LIBSSH2_ERROR_BAD_USE,
                        "Another host key is still being proven");

    if(session->hkprove_state == ssh2_NB_state_idle) {
        const struct hostkey_method *method =
            hostkey_method_for_blob(key, key_len);
        unsigned char *s;

        if(!method || !method->init || !method->sig_verify ||
           !strcmp(method->name, "ssh-dss") || strstr(method->name, "-cert"))
            return ssh2_err(session, LIBSSH2_ERROR_METHOD_NOT_SUPPORTED,
                            "Host key type cannot be proven");
        if(!session->session_id || !session->session_id_len)
            return ssh2_err(session, LIBSSH2_ERROR_BAD_USE,
                            "No key exchange to prove the host key for");
        if(hostkey_already_proven(session, key, key_len))
            return ssh2_err(session, LIBSSH2_ERROR_BAD_USE,
                            "Host key was already asked for on this "
                            "connection, which OpenSSH answers by "
                            "disconnecting");

        /* packet_type(1) + request_len(4) + request + want_reply(1) +
           key_len(4) + key */
        session->hkprove_packet_len = 1 + 4 + (sizeof(request) - 1) + 1 +
                                      4 + key_len;
        s = session->hkprove_packet =
            SSH2_ALLOC(session, session->hkprove_packet_len);
        /* the caller's key is only read here: the proof works on its own
           copy until it ends, also across calls in non-blocking mode, as
           packets read while waiting for the reply can outlive the caller's */
        session->hkprove_key = SSH2_ALLOC(session, key_len);
        if(!s || !session->hkprove_key) {
            hostkey_prove_reset(session);
            return ssh2_err(session, LIBSSH2_ERROR_ALLOC,
                            "Unable to allocate memory for "
                            "hostkeys-prove request");
        }
        memcpy(session->hkprove_key, key, key_len);
        session->hkprove_key_len = key_len;
        session->hkprove_method = method;

        *(s++) = SSH_MSG_GLOBAL_REQUEST;
        ssh2_store_str(&s, request, sizeof(request) - 1);
        *(s++) = 0x01; /* want_reply */
        ssh2_store_str(&s, key, key_len);

        hostkey_drop_global_replies(session);
        memset(&session->hkprove_packet_requirev_state, 0,
               sizeof(session->hkprove_packet_requirev_state));

        session->hkprove_state = ssh2_NB_state_created;
    }

    if(session->hkprove_state == ssh2_NB_state_created) {
        rc = ssh2_transport_send(session, session->hkprove_packet,
                                 session->hkprove_packet_len, NULL, 0);
        if(rc == LIBSSH2_ERROR_EAGAIN)
            return ssh2_err(session, rc,
                            "Would block sending hostkeys-prove request");
        if(rc) {
            hostkey_prove_reset(session);
            return ssh2_err(session, LIBSSH2_ERROR_SOCKET_SEND,
                            "Unable to send hostkeys-prove request");
        }
        SSH2_SAFEFREE(session, session->hkprove_packet);
        if(hostkey_note_proven(session, session->hkprove_key,
                               session->hkprove_key_len)) {
            hostkey_prove_reset(session);
            return ssh2_err(session, LIBSSH2_ERROR_ALLOC,
                            "Unable to allocate memory for "
                            "hostkeys-prove request");
        }
        session->hkprove_state = ssh2_NB_state_sent;
    }

    if(session->hkprove_state == ssh2_NB_state_sent) {
        unsigned char *data = NULL;
        size_t data_len;

        rc = ssh2_packet_requirev(session, reply_codes, &data, &data_len,
                                  0, NULL, 0,
                                  &session->hkprove_packet_requirev_state);
        if(rc == LIBSSH2_ERROR_EAGAIN)
            return ssh2_err(session, rc,
                            "Would block waiting for hostkeys-prove reply");
        if(rc) {
            hostkey_prove_reset(session);
            return ssh2_err(session, rc,
                            "No reply to hostkeys-prove request");
        }

        rc = hostkey_check_proof(session, request, sizeof(request) - 1,
                                 data, data_len);
        SSH2_FREE(session, data);
        hostkey_prove_reset(session);
        return rc;
    }

    hostkey_prove_reset(session);
    return ssh2_err(session, LIBSSH2_ERROR_BAD_USE,
                    "Unexpected hostkeys-prove state");
}

/*
 * Asks the server to prove that it holds a host key it announced (see
 * libssh2_session_hostkey_offered) and verifies the proof with the session's
 * key exchange, so a client can store a new key type such as
 * ssh-mldsa44-ed25519 for a server it already trusts, as OpenSSH's
 * UpdateHostKeys does. Returns 0 when proven. Each key can be asked for once
 * per connection, as OpenSSH disconnects on a second request; a repeat
 * returns LIBSSH2_ERROR_BAD_USE without sending anything. Call it while no
 * other global request (keepalive with reply, tcpip-forward) is waiting for
 * its reply; a reply mixed up with one of those can only make the proof fail.
 */
int libssh2_session_hostkey_prove(LIBSSH2_SESSION *session, const char *key,
                                  size_t key_len)
{
    int rc;

    if(!session || !key || !key_len)
        return LIBSSH2_ERROR_BAD_USE;

    BLOCK_ADJUST(rc, session,
                 hostkey_prove(session, (const unsigned char *)key, key_len));
    return rc;
}
