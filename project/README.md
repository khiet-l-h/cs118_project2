# CS 118 Winter 26 Project 2

1. **Big‑endian integer parsing (`read_be_uint`)**  
   Implemented conversion from a big‑endian byte sequence to a `uint64_t`, validating input length (1–8 bytes). This is used to decode certificate lifetime fields written by `gen_cert.c`.

2. **Lifetime window parsing (`parse_lifetime_window`)**  
   Decode the `LIFETIME` TLV from a certificate into `[not_before || not_after]` as two 64‑bit big‑endian timestamps. The function:
   - Validates pointers and that the TLV length is exactly 16 bytes.  
   - Reads both timestamps from `life->val`.  
   - Ensures `not_before <= not_after`, returning `false` on malformed input.

3. **Lifetime enforcement (`enforce_lifetime_valid`)**  
   Enforces that the current system time falls within the parsed lifetime window. Behavior:
   - Calls `parse_lifetime_window`; on failure, exits with code **6** (malformed lifetime input).  
   - Reads `time(NULL)`; if the system time cannot be read, also exits with **6**.  
   - If `now < not_before` or `now > not_after`, exits with code **1** (invalid/expired certificate).

4. **Security initialization (`init_sec`)**  
   Sets up cryptographic state and role‑specific keys:
   - Generates an ephemeral ECDH keypair via `generate_private_key()` and exports its public key with `derive_public_key()`.  
   - Saves the private key in `priv_key`, exiting with **255** if initialization fails.  
   - **Client role (`CLIENT_CLIENT_HELLO_SEND`)**: loads the CA public key from `ca_public_key.bin` using `load_ca_public_key`, to verify server certificates.  
   - **Server role (`SERVER_CLIENT_HELLO_AWAIT`)**: loads the server certificate from `server.cert` using `load_certificate`, ready to send in the Server Hello.

5. **Client Hello construction (`CLIENT_CLIENT_HELLO_SEND` in `input_sec`)**  
   Builds and sends a complete `CLIENT_HELLO` message:
   - Generates and stores a 32‑byte client nonce in `client_nonce_saved` using `generate_nonce`.  
   - Creates a `CLIENT_HELLO` TLV container with three children:  
     - `VERSION_TAG` containing `PROTOCOL_VERSION`.  
     - `NONCE` containing `client_nonce_saved`.  
     - `PUBLIC_KEY` containing the client’s ephemeral public key (`public_key`, `pub_key_size`).  
   - Saves the constructed `tlv` tree in `client_hello` for later transcript use.  
   - Serializes the message into the provided output buffer and advances the security state to `CLIENT_SERVER_HELLO_AWAIT`.

6. **Server Hello construction (`SERVER_SERVER_HELLO_SEND` in `input_sec`)**  
   Builds and sends a complete `SERVER_HELLO` and derives session keys:
   - Generates a 32‑byte server nonce and stores it in `server_nonce_saved`.  
   - Creates a `SERVER_HELLO` TLV container with:  
     - `NONCE` containing `server_nonce_saved`.  
     - `CERTIFICATE` containing the loaded server certificate (`certificate`, `cert_size`).  
     - `PUBLIC_KEY` containing the server’s ephemeral public key (`public_key`, `pub_key_size`).  
   - Constructs the handshake transcript as the serialized `CLIENT_HELLO`, followed by the serialized server `NONCE` TLV and ephemeral `PUBLIC_KEY` TLV.  
   - Temporarily switches from the ephemeral key to the identity key in `server_key.bin` using `load_private_key` to sign this transcript with `sign`, then restores the ephemeral key via `set_private_key`.  
   - Adds a `HANDSHAKE_SIGNATURE` TLV containing the resulting signature.  
   - Calls `derive_secret()` (ECDH over the ephemeral keys), then `derive_keys()` with salt = `client_nonce_saved || server_nonce_saved` to produce the encryption and MAC keys.  
   - Serializes the final `SERVER_HELLO` into the output buffer and transitions the state to `DATA_STATE`.

