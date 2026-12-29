/* Copyright (C) The libssh2 project and its contributors.
 *
 * A key blob from libssh2_session_hostkey_offered stays valid for the
 * session, as documented, also when the server sends a second
 * hostkeys-00@openssh.com announcement, which is ignored; OpenSSH's own
 * client ends the connection on one. A blob freed by the second announcement
 * shows as a use after free under AddressSanitizer and as changed contents
 * otherwise.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "libssh2_priv.h"
#include "packet.h"

#include <stdio.h>
#include <stdlib.h>

#define KEY_LEN 32

/* SSH_MSG_GLOBAL_REQUEST hostkeys-00@openssh.com without want_reply,
   announcing one ssh-ed25519 key whose bytes are all value */
static unsigned char *announcement(unsigned char value, size_t *len)
{
    static const char request[] = "hostkeys-00@openssh.com";
    static const char type[] = "ssh-ed25519";
    size_t blob_len = 4 + (sizeof(type) - 1) + 4 + KEY_LEN;
    unsigned char *packet;
    unsigned char *s;

    *len = 1 + 4 + (sizeof(request) - 1) + 1 + 4 + blob_len;
    s = packet = malloc(*len);
    if(!packet)
        return NULL;
    *(s++) = SSH_MSG_GLOBAL_REQUEST;
    ssh2_store_str(&s, request, sizeof(request) - 1);
    *(s++) = 0; /* want_reply */
    ssh2_store_u32(&s, (uint32_t)blob_len);
    ssh2_store_str(&s, type, sizeof(type) - 1);
    ssh2_store_u32(&s, KEY_LEN);
    memset(s, value, KEY_LEN);
    return packet;
}

/* hands an announcement to the session as if read from the server, which
   takes the packet over */
static int announce(LIBSSH2_SESSION *session, unsigned char value)
{
    size_t len;
    unsigned char *packet = announcement(value, &len);

    if(!packet)
        return -1;
    return ssh2_packet_add(session, packet, len, SSH2_MAC_CONFIRMED, 0);
}

int main(int argc, char *argv[])
{
    LIBSSH2_SESSION *session;
    const char *key = NULL;
    const char *first;
    size_t key_len = 0;
    size_t first_len;
    int type = 0;
    int failures = 0;
    (void)argv;
    (void)argc;

    if(libssh2_init(LIBSSH2_INIT_NO_CRYPTO)) {
        fprintf(stderr, "libssh2_init() failed\n");
        return 1;
    }

    session = libssh2_session_init();
    if(!session) {
        fprintf(stderr, "libssh2_session_init() failed\n");
        return 1;
    }
    /* past the key exchange, where sshd's announcement arrives */
    session->state &= ~SSH2_STATE_INITIAL_KEX;

    /* one before authentication is not from sshd and does not count */
    if(announce(session, 0x33) ||
       libssh2_session_hostkey_offered(session, 0, &key, &key_len,
                                       &type) != 1) {
        fprintf(stderr, "announcement before authentication offered\n");
        failures++;
    }
    session->state |= SSH2_STATE_AUTHENTICATED;

    if(announce(session, 0x11) ||
       libssh2_session_hostkey_offered(session, 0, &key, &key_len, &type) ||
       type != LIBSSH2_HOSTKEY_TYPE_ED25519 || !key) {
        fprintf(stderr, "first announcement not offered\n");
        libssh2_session_free(session);
        return 1;
    }
    first = key;
    first_len = key_len;

    if(announce(session, 0x22)) {
        fprintf(stderr, "second announcement not taken\n");
        failures++;
    }

    /* the blob handed out before is still there, with the first key */
    if(first_len < KEY_LEN || (unsigned char)first[first_len - 1] != 0x11) {
        fprintf(stderr, "first blob changed by the second announcement\n");
        failures++;
    }
    if(libssh2_session_hostkey_offered(session, 0, &key, &key_len, &type) ||
       key != first || key_len != first_len) {
        fprintf(stderr, "second announcement replaced the first\n");
        failures++;
    }
    if(libssh2_session_hostkey_offered(session, 1, &key, &key_len,
                                       &type) != 1) {
        fprintf(stderr, "second announcement added keys\n");
        failures++;
    }

    libssh2_session_free(session);
    libssh2_exit();

    return failures ? 1 : 0;
}
