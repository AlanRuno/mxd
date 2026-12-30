#ifndef MXD_P2P_H
#define MXD_P2P_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stddef.h>
#include <stdint.h>
#include <time.h>
#include "mxd_blockchain.h"

int mxd_should_relay_block(const mxd_block_t *block, int just_signed);

// Maximum number of peers in the connection pool
#define MXD_MAX_PEERS 256  // Aligned with mxd_dht.h

// Maximum message size
#define MXD_MAX_MESSAGE_SIZE 1048576 // 1MB

// Peer connection states
typedef enum {
  MXD_PEER_DISCONNECTED = 0,
  MXD_PEER_CONNECTING = 1,
  MXD_PEER_CONNECTED = 2,
  MXD_PEER_FAILED = 3
} mxd_peer_state_t;

// Peer information
typedef struct {
  char address[256];       // IP address or hostname
  uint16_t port;           // Port number
  mxd_peer_state_t state;  // Connection state
  uint64_t last_seen;      // Last seen timestamp
  uint32_t latency;        // Connection latency in ms
  uint8_t peer_address[32]; // v6: addr32 = SHA-512(algo_id || pubkey)[0..31] (was 20-byte HASH160)
  uint8_t in_rapid_table;  // Whether peer is in the Rapid Table
  uint32_t rapid_table_position; // Position in the Rapid Table (0 = highest)
} mxd_peer_t;

// Message types
typedef enum {
  MXD_MSG_HANDSHAKE = 0,
  MXD_MSG_PING = 1,
  MXD_MSG_PONG = 2,
  MXD_MSG_GET_PEERS = 3,
  MXD_MSG_PEERS = 4,
  MXD_MSG_GET_BLOCKS = 5,
  MXD_MSG_BLOCKS = 6,
  MXD_MSG_GET_TRANSACTIONS = 7,
  MXD_MSG_TRANSACTIONS = 8,
  MXD_MSG_BLOCK_VALIDATION = 9,
  MXD_MSG_VALIDATION_SIGNATURE = 10,
  MXD_MSG_GET_VALIDATION_CHAIN = 11,
  MXD_MSG_VALIDATION_CHAIN = 12,
  MXD_MSG_RAPID_TABLE_UPDATE = 13,
  MXD_MSG_GENESIS_ANNOUNCE = 14,
  MXD_MSG_GENESIS_SIGN_REQUEST = 15,
  MXD_MSG_GENESIS_SIGN_RESPONSE = 16,
  MXD_MSG_SESSION_TOKEN = 17,
  MXD_MSG_GENESIS_SYNC = 18,  // Genesis member list synchronization
  MXD_MSG_VALIDATOR_JOIN_REQUEST = 19, // Broadcast self-signed JOIN for entry into validator set
  MXD_MSG_VALIDATOR_EVICT_REQUEST = 20, // Active-validator-signed EVICT for removing peer below stake threshold
  MXD_MSG_MAX = MXD_MSG_VALIDATOR_EVICT_REQUEST
} mxd_message_type_t;

// Message header
typedef struct {
  uint32_t magic;          // Network magic number
  mxd_message_type_t type; // Message type
  uint32_t length;         // Payload length
  uint8_t checksum[64];    // SHA-512 checksum of payload
  uint8_t session_token[16]; // Session token for message binding (protocol v3)
} mxd_message_header_t;

// Initialize P2P networking
int mxd_init_p2p(uint16_t port, uint8_t algo_id, const uint8_t *public_key, const uint8_t *private_key);

// Start P2P networking
int mxd_start_p2p(void);

// Stop P2P networking
int mxd_stop_p2p(void);

// Add peer to connection pool
int mxd_add_peer(const char *address, uint16_t port);

// Remove peer from connection pool
int mxd_remove_peer(const char *address, uint16_t port);

// Get peer information
int mxd_get_peer(const char *address, uint16_t port, mxd_peer_t *peer);

// Get all connected peers
int mxd_get_peers(mxd_peer_t *peers, size_t *peer_count);

// Send message to peer
int mxd_send_message(const char *address, uint16_t port,
                     mxd_message_type_t type, const void *payload,
                     size_t payload_length);

// Send message to peer with retry logic
/* Send over an existing persistent connection only (no dial, no token wait). */
int mxd_send_message_if_connected(const char *address, uint16_t port,
                                  mxd_message_type_t type, const void *payload,
                                  size_t payload_length);

int mxd_send_message_with_retry(const char *address, uint16_t port,
                                mxd_message_type_t type, const void *payload,
                                size_t payload_length, int max_retries);

// Broadcast message to all peers
int mxd_broadcast_message(mxd_message_type_t type, const void *payload,
                          size_t payload_length);

// Broadcast message to Rapid Table peers only (priority propagation)
int mxd_broadcast_to_rapid_table(mxd_message_type_t type, const void *payload,
                                size_t payload_length);

// Broadcast block with validation chain to peers
int mxd_broadcast_block_with_validation(const void *block_data, size_t block_length,
                                       const void *validation_chain, size_t validation_length);

// Relay block based on validation signature count (X=3)
int mxd_relay_block_by_validation_count(const void *block_data, size_t block_length,
                                       uint32_t signature_count);

// Send validation signature to next validator in chain
int mxd_send_validation_signature(const char *address, uint16_t port,
                                 const uint8_t *block_hash, uint8_t algo_id,
                                 const uint8_t *validator_id, const uint8_t *signature,
                                 uint16_t signature_length, uint32_t chain_position);

// Request validation chain for block
int mxd_request_validation_chain(const char *address, uint16_t port,
                                const uint8_t *block_hash);

// Update peer's Rapid Table status
int mxd_update_peer_rapid_table_status(const char *address, uint16_t port,
                                      uint8_t in_rapid_table, uint32_t position);

// Get peers from Rapid Table only
int mxd_get_rapid_table_peers(mxd_peer_t *peers, size_t *peer_count);

// Set minimum number of signatures required for block relay
int mxd_set_min_relay_signatures(uint32_t threshold);

// Get minimum number of signatures required for block relay
uint32_t mxd_get_min_relay_signatures(void);

// Set message handler callback
typedef void (*mxd_message_handler_t)(const char *address, uint16_t port,
                                      mxd_message_type_t type,
                                      const void *payload,
                                      size_t payload_length);
int mxd_set_message_handler(mxd_message_handler_t handler);

// Start DHT-based peer discovery
int mxd_start_peer_discovery(void);

// Stop DHT-based peer discovery
int mxd_stop_peer_discovery(void);

/**
 * Reset rate limiting counters.
 * 
 * @return 0 on success, -1 if P2P is not initialized
 */
int mxd_reset_rate_limit(void);

// Enable NAT traversal
int mxd_enable_nat_traversal(void);

// Disable NAT traversal
int mxd_disable_nat_traversal(void);

// Get number of active connections
int mxd_get_connection_count(void);

// Get number of authenticated connections (with completed handshake and session token)
int mxd_get_authenticated_connection_count(void);

// Get number of known peers from DHT
int mxd_get_known_peer_count(void);

// Peer connection information
typedef struct {
    char address[256];
    uint16_t port;
    uint64_t connected_at;
    uint64_t last_keepalive_sent;
    uint64_t last_keepalive_received;
    int keepalive_failures;
} mxd_peer_info_t;

// Get detailed information about peer connections
int mxd_get_peer_connections(mxd_peer_info_t* peer_info, size_t* count);

// Get unified peer list (all peers we've communicated with)
int mxd_get_unified_peers(mxd_peer_info_t* peer_info, size_t* count);

// Keepalive decision for one peer record (pure function, unit-tested).
//   now           current time
//   activated_at  when the record was (re)activated (0 = unknown)
//   last_sent     last time we sent the peer anything (0 = never)
//   last_received last time anything valid arrived from the peer (0 = never)
// TIMED_OUT when the peer has been silent for more than timeout_s, measured from
// last_received or — if we never heard from it — from activated_at; PING when we
// have not sent anything for interval_s (or never); OK otherwise.
typedef enum {
    MXD_PEER_LIVENESS_OK = 0,
    MXD_PEER_LIVENESS_PING = 1,
    MXD_PEER_LIVENESS_TIMED_OUT = 2
} mxd_peer_liveness_t;

mxd_peer_liveness_t mxd_p2p_peer_liveness(time_t now, time_t activated_at, time_t last_sent,
                                          time_t last_received, int interval_s, int timeout_s);

// PEERS reply (answer to GET_PEERS):
//   [count:4][address:256 + port:2 + network_type_len:1 + network_type:N]...
// One reply carries at most MXD_PEERS_PER_MESSAGE entries; an entry takes at
// most MXD_PEERS_ENTRY_MAX_SIZE bytes on the wire.
#include "mxd_dht.h"
#define MXD_PEERS_PER_MESSAGE 100
#define MXD_PEERS_ENTRY_MAX_SIZE (256 + sizeof(uint16_t) + 1 + 32)

// Build the PEERS payload from the active entries of `peers` (pure function,
// unit-tested). Never serialises more than MXD_PEERS_PER_MESSAGE entries and
// never writes past the buffer it allocates; the count field equals the
// number of entries written. *out_len receives the payload length and
// *out_count (optional) the number of entries. Returns a malloc'ed buffer the
// caller frees, or NULL on allocation failure.
uint8_t *mxd_p2p_build_peers_payload(const mxd_dht_node_t *peers, size_t peer_count,
                                     size_t *out_len, size_t *out_count);

// Write n bytes to a connected socket without ever waiting on the peer for
// longer than told (unit-tested). The call gives up when the socket has
// accepted no byte for stall_ms, and in any case budget_ms after it began.
// Returns 0 when all n bytes are in the socket buffer and -1 otherwise, with
// errno set (ETIMEDOUT when the peer did not read in time). After -1 an
// unknown part of the bytes may have been sent. This is the loop that writes
// every frame the node sends to a peer, with the limits given by the caller:
// a peer that stops reading costs the thread that sends to it a bounded time
// and then loses its connection.
int mxd_p2p_write_bounded(int sock, const void *buffer, size_t n, int stall_ms, int budget_ms);

// Test hook: the limits of one send (milliseconds) and the silence (seconds)
// after which an inbound connection gives way to a new one from the same
// address. A negative value leaves that setting as it is.
void mxd_test_set_p2p_timing(int stall_ms, int budget_ms, int stale_s);

// Test hook: the number of connection slots that some connection owns.
int mxd_test_p2p_slots_in_use(void);

// Get node's public and private keys
int mxd_get_node_keys(uint8_t *public_key_out, uint8_t *private_key_out);
int mxd_get_node_algo_id(uint8_t *out_algo_id);

#ifdef __cplusplus
}
#endif

#endif // MXD_P2P_H
