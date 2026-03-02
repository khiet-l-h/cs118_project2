#include <unistd.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

#include "libsecurity.h"
#include "io.h"
#include "consts.h"

int state_sec = 0;
char *hostname = NULL;
EVP_PKEY *priv_key = NULL;
tlv *client_hello = NULL;
tlv *server_hello = NULL;
bool inc_mac = false;

// global nonces
uint8_t client_nonce_saved[NONCE_SIZE];
uint8_t server_nonce_saved[NONCE_SIZE];

static uint64_t read_be_uint(const uint8_t* bytes, size_t nbytes) {
    // UNUSED(bytes);
    // UNUSED(nbytes);
    // TODO: parse an unsigned integer from a big-endian byte sequence.
    // Hint: this is used for certificate lifetime fields.

    if (bytes == NULL || nbytes == 0 || nbytes > sizeof(uint64_t)) {
        return 0;
    }

    // reconstruct big endian order 
    uint64_t value = 0;
    for (size_t i = 0; i < nbytes; i++) {
        value = (value << 8) | (uint64_t) bytes[i];
    }
    return value;
}

static bool parse_lifetime_window(const tlv* life, uint64_t* start_ts, uint64_t* end_ts) {
    // UNUSED(life);
    // UNUSED(start_ts);
    // UNUSED(end_ts);
    // TODO: decode [not_before || not_after] from CERTIFICATE/LIFETIME.
    // Return false on malformed input (NULL pointers, wrong length, invalid range).

    if (life == NULL || start_ts == NULL || end_ts == NULL) {
        return false;
    }

    // lifetime must contain two 64-bit big-endian timestamps.
    if (life->length != 16 || life->val == NULL) {
        return false;
    }

    *start_ts = read_be_uint(life->val, 8);
    *end_ts = read_be_uint(life->val + 8, 8);

    if (*start_ts > *end_ts) {
        return false;
    }

    return true;
}

static void enforce_lifetime_valid(const tlv* life) {
    // UNUSED(life);
    // TODO: enforce lifetime validity against current time.
    // Exit with code 1 for invalid/expired cert, code 6 for malformed time inputs.
    uint64_t start_ts = 0, end_ts = 0;

    if (!parse_lifetime_window(life, &start_ts, &end_ts)) {
        exit(6);  // malformed lifetime encoding
    }

    time_t now_time = time(NULL);
    if (now_time == (time_t) -1) {
        // treat an inability to read system time as malformed lifetime input.
        exit(6);
    }
    uint64_t now = (uint64_t) now_time;

    if (now < start_ts || now > end_ts) {
        exit(1);  // expired or not yet valid
    }
}

void init_sec(int initial_state, char* peer_host, bool bad_mac) {
    state_sec = initial_state;
    hostname = peer_host;
    inc_mac = bad_mac;
    init_io();

    // TODO: initialize keys and role-specific state.

    // generate an ephemeral ECDH keypair for this connection and export its public
    // key; used for key agreement during the handshake.
    generate_private_key();
    derive_public_key();
    priv_key = get_private_key();

    if (priv_key == NULL) {
        exit(255);
    }

    // role-specific initialization.
    if (state_sec == CLIENT_CLIENT_HELLO_SEND) {
        // client needs the CA public key to verify the server certificate.
        // CA public key is stored in "ca_public_key.bin".
        load_ca_public_key("ca_public_key.bin");
    } else if (state_sec == SERVER_CLIENT_HELLO_AWAIT) {
        // server needs its certificate to send to clients during the handshake.
        // server certificate is stored in "server.cert".
        load_certificate("server.cert");
    }
}

ssize_t input_sec(uint8_t* out_buf, size_t out_cap) {
    switch ( state_sec ) {
    case CLIENT_CLIENT_HELLO_SEND: {
        print("SEND CLIENT HELLO");
        // UNUSED(out_buf);
        // UNUSED(out_cap);
        // TODO: build CLIENT_HELLO with VERSION_TAG, NONCE, and PUBLIC_KEY TLVs.
        // Save client nonce for later key derivation and advance to CLIENT_SERVER_HELLO_AWAIT.

        // generate and save the client nonce for later key derivation
        generate_nonce(client_nonce_saved, NONCE_SIZE);

        // build CLIENT_HELLO container
        tlv* ch = create_tlv(CLIENT_HELLO);

        // VERSION_TAG child
        uint8_t version = PROTOCOL_VERSION;
        tlv* version_tlv = create_tlv(VERSION_TAG);
        add_val(version_tlv, &version, 1);
        add_tlv(ch, version_tlv);

        // NONCE child
        tlv* nonce_tlv = create_tlv(NONCE);
        add_val(nonce_tlv, client_nonce_saved, NONCE_SIZE);
        add_tlv(ch, nonce_tlv);

        // PUBLIC_KEY child (ephemeral client key).
        tlv* pub_tlv = create_tlv(PUBLIC_KEY);
        add_val(pub_tlv, public_key, (uint16_t) pub_key_size);
        add_tlv(ch, pub_tlv);

        // save full Client Hello for transcript signing later 
        client_hello = ch;

        // Serialize into out_buf.
        uint16_t len = serialize_tlv(out_buf, ch);
        if (len == 0 || len > out_cap) {
            exit(6);
        }

        // advance state to CLIENT_SERVER_HELLO_AWAIT
        state_sec = CLIENT_SERVER_HELLO_AWAIT;

        return (ssize_t) len;
    }
    case SERVER_SERVER_HELLO_SEND: {
        print("SEND SERVER HELLO");
        // UNUSED(out_buf);
        // UNUSED(out_cap);
        // TODO: build SERVER_HELLO with NONCE, CERTIFICATE, PUBLIC_KEY, HANDSHAKE_SIGNATURE.
        // Sign the expected handshake transcript, derive session keys, then enter DATA_STATE.

        // generate server nonce
        generate_nonce(server_nonce_saved, NONCE_SIZE);

        // build SERVER_HELLO container
        tlv* sh = create_tlv(SERVER_HELLO);

        // NONCE TLV
        tlv* nonce_tlv = create_tlv(NONCE);
        add_val(nonce_tlv, server_nonce_saved, NONCE_SIZE);
        add_tlv(sh, nonce_tlv);

        // CERTIFICATE TLV.
        tlv* cert_tlv = create_tlv(CERTIFICATE);
        add_val(cert_tlv, certificate, (uint16_t) cert_size);
        add_tlv(sh, cert_tlv);

        // PUBLIC_KEY TLV (server ephemeral).
        // Ensure public_key/pub_key_size reflect the current ephemeral key.
        derive_public_key();
        tlv* pub_tlv = create_tlv(PUBLIC_KEY);
        add_val(pub_tlv, public_key, (uint16_t) pub_key_size);
        add_tlv(sh, pub_tlv);

        // Build handshake transcript: ClientHello || ServerNonceTLV || ServerEphemeralPubKeyTLV.
        uint8_t transcript[4096];
        uint16_t offset = 0;
        offset += serialize_tlv(transcript + offset, client_hello);
        offset += serialize_tlv(transcript + offset, nonce_tlv);
        offset += serialize_tlv(transcript + offset, pub_tlv);

        // Temporarily switch to the identity key to sign the transcript.
        EVP_PKEY* eph_key = get_private_key();
        load_private_key("server_key.bin");
        uint8_t sig_buf[255];
        size_t sig_len = sign(sig_buf, transcript, offset);
        if (sig_len == 0 || sig_len > sizeof(sig_buf)) {
            exit(6);
        }
        // Restore ephemeral key for ECDH.
        set_private_key(eph_key);

        tlv* sig_tlv = create_tlv(HANDSHAKE_SIGNATURE);
        add_val(sig_tlv, sig_buf, (uint16_t) sig_len);
        add_tlv(sh, sig_tlv);

        // Derive shared secret and session keys.
        // Peer public key should already be loaded when CLIENT_HELLO was received.
        derive_secret();

        uint8_t salt[NONCE_SIZE * 2];
        memcpy(salt, client_nonce_saved, NONCE_SIZE);
        memcpy(salt + NONCE_SIZE, server_nonce_saved, NONCE_SIZE);
        derive_keys(salt, sizeof(salt));

        // Serialize final SERVER_HELLO.
        uint16_t final_len = serialize_tlv(out_buf, sh);
        free_tlv(sh);

        state_sec = DATA_STATE;
        return (ssize_t) final_len;
    }
    case DATA_STATE: {
        UNUSED(out_buf);
        UNUSED(out_cap);
        // TODO: read plaintext from stdin, encrypt it, compute MAC, serialize DATA TLV.
        // If `inc_mac` is true, intentionally corrupt the MAC for testing.
        return (ssize_t) 0;
    }
    default:
        // TODO: handle unexpected states.
        return (ssize_t) 0;
    }
}

void output_sec(uint8_t* in_buf, size_t in_len) {
    switch (state_sec) {
    case SERVER_CLIENT_HELLO_AWAIT: {
        print("RECV CLIENT HELLO");
        UNUSED(in_buf);
        UNUSED(in_len);
        // TODO: parse CLIENT_HELLO, validate required fields and protocol version.
        // Load peer ephemeral key, store client nonce, and transition to SERVER_SERVER_HELLO_SEND.
        break;
    }
    case CLIENT_SERVER_HELLO_AWAIT: {
        print("RECV SERVER HELLO");
        UNUSED(in_buf);
        UNUSED(in_len);
        // TODO: parse SERVER_HELLO and verify certificate chain/lifetime/hostname.
        // Verify handshake signature, load server ephemeral key, derive keys, enter DATA_STATE.
        // Required exit codes: bad cert(1), bad identity(2), bad handshake sig(3), malformed(6).
        break;
    }
    case DATA_STATE: {
        UNUSED(in_buf);
        UNUSED(in_len);
        // TODO: parse DATA, verify MAC before decrypting, then output plaintext.
        // Required exit code: bad MAC(5), malformed(6).
        break;
    }
    default:
        // TODO: handle unexpected states.
        break;
    }
}
