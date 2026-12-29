/* Copyright (C) The libssh2 project and its contributors.
 *
 * Signing data with a private key and verifying a signature with a public
 * key, outside of a login. Not part of upstream libssh2.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "libssh2_priv.h"

#include "misc.h"
#include "userauth.h"

/*
 * Signs data with a private key loaded from memory and returns the signature
 * blob an agent would: string algorithm and string signature, where security
 * key signatures follow the algorithm without a length of their own.
 *
 * flags picks the algorithm for RSA keys: 0x04 for rsa-sha2-512, 0x02 for
 * rsa-sha2-256 and otherwise ssh-rsa. It is ignored for other keys.
 */
int libssh2_sign_with_keydata(LIBSSH2_SESSION *session,
                              const char *keydata, size_t keydata_len,
                              const char *passphrase,
                              int datavec, const struct iovec data[],
                              unsigned char **signature,
                              size_t *signature_len,
                              unsigned int flags)
{
    const struct hostkey_method **methods = ssh2_hostkey_methods();
    const struct hostkey_method *method = NULL;
    void *abstract = NULL;
    char *name = NULL;
    unsigned char *pubkeydata = NULL;
    size_t pubkeydata_len = 0;
    unsigned char *raw_sig = NULL;
    size_t raw_sig_len = 0;
    size_t name_len;
    size_t blob_len;
    unsigned char *s;
    int is_sk;
    int rc;

    if(!session)
        return LIBSSH2_ERROR_BAD_USE;
    if(!keydata || !signature || !signature_len || !data)
        return ssh2_err(session, LIBSSH2_ERROR_BAD_USE,
                        "Invalid parameters for signing data");

    *signature = NULL;
    *signature_len = 0;

    rc = ssh2_pub_privkey(session, &name, &pubkeydata, &pubkeydata_len,
                          NULL, keydata, keydata_len, passphrase);
    if(rc)
        return ssh2_err(session, LIBSSH2_ERROR_FILE,
                        "Unable to extract public key from private key data");
    /* only the name was wanted */
    if(pubkeydata)
        SSH2_FREE(session, pubkeydata);

    if(!strcmp(name, "ssh-rsa") && (flags & (0x04 | 0x02))) {
        static const char sha2_512[] = "rsa-sha2-512";
        static const char sha2_256[] = "rsa-sha2-256";
        char *sha2_name = SSH2_ALLOC(session, sizeof(sha2_512));
        SSH2_FREE(session, name);
        if(!sha2_name)
            return ssh2_err(session, LIBSSH2_ERROR_ALLOC,
                            "Unable to allocate memory for signing method");
        memcpy(sha2_name, (flags & 0x04) ? sha2_512 : sha2_256,
               sizeof(sha2_512));
        name = sha2_name;
    }

    /* methods that can only verify have no private key support */
    for(; *methods && (*methods)->name; methods++) {
        if((*methods)->initPEM && (*methods)->signv &&
           !strcmp((*methods)->name, name)) {
            method = *methods;
            break;
        }
    }
    if(!method) {
        SSH2_FREE(session, name);
        return ssh2_err(session, LIBSSH2_ERROR_METHOD_NONE,
                        "No suitable private key method found");
    }

    if(method->initPEM(session, NULL, keydata, keydata_len, passphrase,
                       &abstract)) {
        SSH2_FREE(session, name);
        return ssh2_err(session, LIBSSH2_ERROR_FILE,
                        "Unable to initialize private key");
    }

    rc = method->signv(session, &raw_sig, &raw_sig_len, datavec, data,
                       &abstract);
    if(method->dtor)
        method->dtor(session, &abstract);
    if(rc || !raw_sig) {
        SSH2_FREE(session, name);
        return ssh2_err(session, LIBSSH2_ERROR_PUBLICKEY_UNVERIFIED,
                        "Unable to sign with private key");
    }

    /* certificates sign as the key they are for */
    ssh2_userauth_plain_method(name);
    name_len = strlen(name);
    is_sk = !strncmp(name, "sk-", 3);

    blob_len = 4 + name_len + (is_sk ? 0 : 4) + raw_sig_len;
    s = *signature = SSH2_ALLOC(session, blob_len);
    if(!s) {
        SSH2_FREE(session, raw_sig);
        SSH2_FREE(session, name);
        return ssh2_err(session, LIBSSH2_ERROR_ALLOC,
                        "Unable to allocate memory for signature blob");
    }
    *signature_len = blob_len;

    ssh2_store_str(&s, name, name_len);
    if(is_sk)
        memcpy(s, raw_sig, raw_sig_len);
    else
        ssh2_store_str(&s, raw_sig, raw_sig_len);

    SSH2_FREE(session, raw_sig);
    SSH2_FREE(session, name);
    return 0;
}

/* whether the len bytes at str are exactly the string name */
static int is_name(const unsigned char *str, size_t len, const char *name)
{
    return len == strlen(name) && !memcmp(str, name, len);
}

/*
 * Verifies a signature blob like libssh2_sign_with_keydata() returns, string
 * algorithm and string signature, made over data with the key in a public key
 * blob, using the checks for a server's host key signature. The algorithm must
 * fit the key: the key type itself, or rsa-sha2-256 or rsa-sha2-512 for
 * ssh-rsa keys.
 *
 * Returns 0 when the signature verifies and a negative number otherwise.
 */
int libssh2_verify_with_publickey(LIBSSH2_SESSION *session,
                                  const unsigned char *pubkey,
                                  size_t pubkey_len,
                                  const unsigned char *signature,
                                  size_t signature_len,
                                  const unsigned char *data,
                                  size_t data_len)
{
    const struct hostkey_method **methods = ssh2_hostkey_methods();
    const struct hostkey_method *method = NULL;
    struct string_buf buf;
    unsigned char *keytype;
    unsigned char *algorithm;
    unsigned char *raw_sig;
    size_t keytype_len;
    size_t algorithm_len;
    size_t raw_sig_len;
    void *abstract = NULL;
    int rc;

    if(!session)
        return LIBSSH2_ERROR_BAD_USE;
    if(!pubkey || !signature || !data)
        return ssh2_err(session, LIBSSH2_ERROR_BAD_USE,
                        "Invalid parameters for verifying a signature");

    buf.data = SSH2_UNCONST(pubkey);
    buf.dataptr = buf.data;
    buf.len = pubkey_len;
    if(ssh2_get_string(&buf, &keytype, &keytype_len))
        return ssh2_err(session, LIBSSH2_ERROR_PUBLICKEY_UNVERIFIED,
                        "Unable to read the public key type");

    /* the signature blob holds the algorithm and the signature and nothing
       else, as the host key methods skip the name without looking at it */
    buf.data = SSH2_UNCONST(signature);
    buf.dataptr = buf.data;
    buf.len = signature_len;
    if(ssh2_get_string(&buf, &algorithm, &algorithm_len) ||
       ssh2_get_string(&buf, &raw_sig, &raw_sig_len) ||
       !ssh2_eob(&buf))
        return ssh2_err(session, LIBSSH2_ERROR_PUBLICKEY_UNVERIFIED,
                        "Unable to read the signature");

    if(!(algorithm_len == keytype_len &&
         !memcmp(algorithm, keytype, keytype_len)) &&
       !(is_name(keytype, keytype_len, "ssh-rsa") &&
         (is_name(algorithm, algorithm_len, "rsa-sha2-256") ||
          is_name(algorithm, algorithm_len, "rsa-sha2-512"))))
        return ssh2_err(session, LIBSSH2_ERROR_PUBLICKEY_UNVERIFIED,
                        "The signature algorithm does not fit the key");

    for(; *methods && (*methods)->name; methods++) {
        if((*methods)->init && (*methods)->sig_verify &&
           is_name(algorithm, algorithm_len, (*methods)->name)) {
            method = *methods;
            break;
        }
    }
    if(!method)
        return ssh2_err(session, LIBSSH2_ERROR_METHOD_NONE,
                        "No method verifies this signature algorithm");

    if(method->init(session, pubkey, pubkey_len, &abstract))
        return ssh2_err(session, LIBSSH2_ERROR_PUBLICKEY_UNVERIFIED,
                        "Unable to read the public key");

    rc = method->sig_verify(session, signature, signature_len,
                            data, data_len, &abstract);
    if(method->dtor)
        method->dtor(session, &abstract);

    if(rc)
        return ssh2_err(session, LIBSSH2_ERROR_PUBLICKEY_UNVERIFIED,
                        "The signature does not verify");
    return 0;
}
