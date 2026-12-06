#ifndef LIBSSH2_SNTRUP761_H
#define LIBSSH2_SNTRUP761_H
/*
 * Streamlined NTRU Prime sntrup761 for the sntrup761x25519-sha512 key exchange.
 *
 * sntrup761.c is OpenSSH 10.2's copy (revision 1.8, generated from SUPERCOP
 * 20240808), which is in the public domain. This header stands in for what it
 * includes from OpenSSH: the crypto_api.h types and sizes, randomness and
 * SHA-512 from the libssh2 crypto backend, and the variables that keep the
 * compiler from optimising the constant-time code.
 *
 * The functions and variables are renamed into the _libssh2_ namespace so they
 * do not clash with another copy of the code in the same program.
 */

#include "libssh2_priv.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define USE_SNTRUP761X25519 1

typedef int8_t crypto_int8;
typedef uint8_t crypto_uint8;
typedef int16_t crypto_int16;
typedef uint16_t crypto_uint16;
typedef int32_t crypto_int32;
typedef uint32_t crypto_uint32;
typedef int64_t crypto_int64;
typedef uint64_t crypto_uint64;

#define crypto_kem_sntrup761_PUBLICKEYBYTES 1158
#define crypto_kem_sntrup761_SECRETKEYBYTES 1763
#define crypto_kem_sntrup761_CIPHERTEXTBYTES 1039
#define crypto_kem_sntrup761_BYTES 32

#define crypto_kem_sntrup761_keypair _libssh2_sntrup761_keypair
#define crypto_kem_sntrup761_enc _libssh2_sntrup761_enc
#define crypto_kem_sntrup761_dec _libssh2_sntrup761_dec
#define crypto_int16_optblocker _libssh2_sntrup761_int16_optblocker
#define crypto_int32_optblocker _libssh2_sntrup761_int32_optblocker
#define crypto_int64_optblocker _libssh2_sntrup761_int64_optblocker

/* all return 0; decapsulation of a bad ciphertext gives a secret the other
   side does not have instead of failing */
int crypto_kem_sntrup761_keypair(unsigned char *pk, unsigned char *sk);
int crypto_kem_sntrup761_enc(unsigned char *cstr, unsigned char *k,
                             const unsigned char *pk);
int crypto_kem_sntrup761_dec(unsigned char *k, const unsigned char *cstr,
                             const unsigned char *sk);

/* whether randomness or SHA-512 failed in the calls above on this thread
   since the last check, which forgets it. The code cannot return a failure
   itself, so a caller checks after each call and fails the key exchange, as
   a key made without randomness would be guessable */
int _libssh2_sntrup761_failed(void);

#ifdef LIBSSH2_SNTRUP761_SOURCE

extern volatile crypto_int16 crypto_int16_optblocker;
extern volatile crypto_int32 crypto_int32_optblocker;
extern volatile crypto_int64 crypto_int64_optblocker;

volatile crypto_int16 crypto_int16_optblocker = 0;
volatile crypto_int32 crypto_int32_optblocker = 0;
volatile crypto_int64 crypto_int64_optblocker = 0;

#ifdef _MSC_VER
#define SNTRUP761_THREAD_LOCAL __declspec(thread)
#else
#define SNTRUP761_THREAD_LOCAL __thread
#endif

static SNTRUP761_THREAD_LOCAL int sntrup761_failure;

int _libssh2_sntrup761_failed(void)
{
    int failed = sntrup761_failure;
    sntrup761_failure = 0;
    return failed;
}

/* OpenSSH takes these from arc4random, which cannot fail. A failing random
   source is recorded, and the buffer zeroed rather than left as it was, for
   _libssh2_sntrup761_failed */
static void
sntrup761_randombytes(void *buf, size_t len)
{
    if(_libssh2_random((unsigned char *)buf, len)) {
        memset(buf, 0, len);
        sntrup761_failure = 1;
    }
}

#define randombytes(buf, len) sntrup761_randombytes((buf), (len))

#define crypto_hash_sha512_BYTES 64U

static int
crypto_hash_sha512(unsigned char *out, const unsigned char *in,
                   unsigned long long inlen)
{
    libssh2_sha512_ctx ctx;
    int ok = libssh2_sha512_init(&ctx);

    if(ok) {
        ok = libssh2_sha512_update(ctx, in, (size_t)inlen);
        /* final also releases the context */
        ok = libssh2_sha512_final(ctx, out) && ok;
    }
    if(!ok) {
        memset(out, 0, crypto_hash_sha512_BYTES);
        sntrup761_failure = 1;
    }
    return 0;
}

#endif /* LIBSSH2_SNTRUP761_SOURCE */

#endif /* LIBSSH2_SNTRUP761_H */
