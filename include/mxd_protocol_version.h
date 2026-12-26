#ifndef MXD_PROTOCOL_VERSION_H
#define MXD_PROTOCOL_VERSION_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>

/**
 * MXD Protocol Versioning
 *
 * Version History:
 * - v1: Initial blockchain (SHA-512, Ed25519)
 * - v2: Hybrid cryptography (Ed25519 + Dilithium5)
 * - v3: Smart contracts with state root tracking
 * - v4: Deterministic on-chain validator scoring
 * - v5: Deterministic proposer + finalization gate + skip timeout
 * - v6: addr32 validator identity (proposer_id, next_proposer, score
 *       entries, rapid membership, validation chain widened to 32 bytes;
 *       score entry size 48->60). Block-format change.
 * - v7: domain-tag cascade — SHA-512 chain_id, SHA-512 fallback proposer
 *       index, MXD-VAL-V1/MXD-P2P-V1/MXD-BRG-V1/MXD-CONS-1 domain tags
 *       prefixed to validator/p2p/bridge/consensus signed payloads, P2P
 *       handshake protocol_version bumped 5->6. Wire-format-breaking;
 *       requires fresh genesis on all networks.
 * - v12: block acceptance becomes a consensus rule instead of a courtesy.
 *        A block at or above the v12 activation height is valid only if
 *        (1) its proposer belongs to the committed order of its parent and
 *        signed position 0, every signer belongs to that order and every
 *        signature verifies; (2) its version is the one required at its
 *        height; (3) its Merkle, contract-state and validator-score roots match
 *        its content; (4) every transaction in it is fully valid against the
 *        state left by its parent. The block hash additionally binds the
 *        height and a root over the JOIN/EVICT entries, and the bridge rules
 *        (destination chain, source chain, authorised contract, caps, admin
 *        nonce) are evaluated in consensus. On a network that carries a
 *        validator admission list, JOIN and EVICT entries are valid only as
 *        the list allows. Same wire format; blocks below the activation
 *        height keep the rules they were produced under.
 * - v11: (1) the block hash binds proposer_id (32 bytes appended to the hashed
 *        header), so competing proposals with identical content no longer
 *        collide on one hash; (2) deterministic signer skip in the validation
 *        chain: at position K the signer must be the first validator of the
 *        canonical order not yet in the chain, or a later one whose signed
 *        timestamp is at least rank × MXD_SIGN_SKIP_MS after the previous
 *        signature — so an offline validator delays the chain by 10 s per rank
 *        instead of stalling it below quorum. Same wire format.
 * - v10: PQ-only validator admission — a block-embedded JOIN (and the gossip
 *        JOIN request behind it) is valid only for a Dilithium5 (ML-DSA-87)
 *        identity. Existing members are untouched; genesis (h=0) is exempt.
 *        Closes the MXD-PQ-00 "consensus gap" for new validators. Same wire format.
 * - v9: committed-order hygiene — validators evicted on-chain are dropped
 *       from the committed validator_scores inherited from the previous
 *       block, so the proposer rotation and the validation-chain signing
 *       order (both derived from those scores) no longer contain dead
 *       slots. First v9 block replays v8 evictions once. Same wire format.
 * - v8: peer-driven validator EVICTION (Phase 3 of permissionless
 *       validator-management). Block layout gains a
 *       rapid_eviction_entries[] field; pre-v8 blocks ignore it.
 *       Wire-format-breaking — bump requires either fresh genesis or a
 *       coordinated activation_height after which proposers begin
 *       emitting v8 blocks.
 */

#define MXD_PROTOCOL_VERSION_1 1
#define MXD_PROTOCOL_VERSION_2 2
#define MXD_PROTOCOL_VERSION_3 3
#define MXD_PROTOCOL_VERSION_4 4
#define MXD_PROTOCOL_VERSION_5 5
#define MXD_PROTOCOL_VERSION_6 6
#define MXD_PROTOCOL_VERSION_7 7
#define MXD_PROTOCOL_VERSION_8 8
#define MXD_PROTOCOL_VERSION_9 9
#define MXD_PROTOCOL_VERSION_10 10
#define MXD_PROTOCOL_VERSION_11 11
#define MXD_PROTOCOL_VERSION_12 12

#define MXD_CURRENT_PROTOCOL_VERSION MXD_PROTOCOL_VERSION_12

// Activation heights for protocol upgrades
// These define when new protocol versions become mandatory
typedef struct {
    uint32_t v2_activation_height;  // Height when v2 activated (historical)
    uint32_t v3_activation_height;  // Height when v3 will activate (future)
    uint32_t v4_activation_height;  // Height when v4 will activate (on-chain scoring)
    uint32_t v5_activation_height;  // Deterministic proposer + finalization gate + skip timeout
    uint32_t v6_activation_height;  // addr32 validator identity (block-format change)
    uint32_t v7_activation_height;  // Domain-tag cascade + SHA-512 chain_id (wire-format change)
    uint32_t v8_activation_height;  // Peer-driven EVICT block field (Phase 3 validator-mgmt)
    uint32_t v9_activation_height;  // Evicted validators dropped from committed scores / proposer+signing order
    uint32_t v10_activation_height; // Validator JOIN admitted only for Dilithium5 identities
    uint32_t v11_activation_height; // proposer_id in the block hash + deterministic signer skip
    uint32_t v12_activation_height; // authenticated blocks, full transaction validation, bridge rules in consensus
} mxd_activation_heights_t;

// Network-specific activation heights
typedef enum {
    MXD_NETWORK_MAINNET = 0,
    MXD_NETWORK_TESTNET = 1,
    MXD_NETWORK_DEVNET = 2
} mxd_network_type_t;

/**
 * Get activation heights for a specific network
 *
 * @param network Network type (mainnet, testnet, devnet)
 * @return Activation heights structure
 */
mxd_activation_heights_t mxd_get_activation_heights(mxd_network_type_t network);

/**
 * Get the required protocol version for a given block height
 *
 * @param height Block height
 * @param network Network type
 * @return Required protocol version (1..12)
 */
uint32_t mxd_get_required_protocol_version(uint32_t height, mxd_network_type_t network);

/**
 * Check if a block version is valid for its height
 *
 * @param block_version Version specified in block
 * @param height Block height
 * @param network Network type
 * @return 1 if valid, 0 if invalid
 */
int mxd_is_valid_block_version(uint32_t block_version, uint32_t height,
                                mxd_network_type_t network);

/**
 * Get network type from configuration
 *
 * @return Current network type
 */
mxd_network_type_t mxd_get_network_type(void);

/**
 * Set network type (for testing purposes)
 *
 * @param network Network type to set
 */
void mxd_set_network_type(mxd_network_type_t network);

/**
 * Whether the v12 rules govern a block at this height on the current network.
 * Genesis (height 0) is never governed by them: it has no parent to be
 * authenticated against.
 *
 * @param height Block height
 * @return 1 if the block must satisfy the v12 rules, 0 otherwise
 */
int mxd_v12_applies(uint32_t height);

/**
 * Bridge parameters that are consensus rules from v12 (MXD-API-01 §6.2).
 *
 * They are fixed in the binary, per network and per height, like the
 * activation heights: a mint that breaks them invalidates its block on every
 * node. They are not an on-chain parameter because admin transactions are
 * signed by the oracles, and the caps exist to bound the damage of a
 * compromised oracle quorum.
 *
 *   max_per_mint      largest amount one mint may create (0 = no cap)
 *   max_per_day       largest amount the mints of one UTC day may create,
 *                     the day being block.timestamp / 86400 (0 = no cap)
 *   max_total_supply  the total supply never exceeds this
 */
typedef struct {
    uint64_t max_per_mint;
    uint64_t max_per_day;
    uint64_t max_total_supply;
} mxd_bridge_limits_t;

mxd_bridge_limits_t mxd_get_bridge_limits(mxd_network_type_t network, uint32_t height);

/**
 * Whether a bridge mint may name `source_chain_id` as its source chain on
 * `network`: BSC mainnet (56) on mainnet, BSC testnet (97) on testnet, either
 * on devnet.
 */
int mxd_bridge_source_chain_allowed(mxd_network_type_t network, uint32_t source_chain_id);

/**
 * Override the devnet per-mint and per-day caps (tests). Devnet has none by
 * default; mainnet and testnet values are fixed in the binary.
 */
void mxd_set_devnet_bridge_limits(uint64_t max_per_mint, uint64_t max_per_day);

/**
 * Checkpoints: (height, block hash) pairs fixed in the binary, per network.
 *
 * A block at a checkpointed height is accepted only with that hash, on every
 * ingest path. Because each hash covers its parent's, one checkpoint pins
 * every header below it: a node syncing from genesis cannot be served another
 * history. The last checkpoint is also the reorganization floor: no candidate
 * replaces a block at or below it, whatever signatures it carries.
 *
 * Checkpoints are a local rule about which chain a node follows; they do not
 * change which new blocks are valid.
 */
typedef struct {
    uint32_t height;
    uint8_t hash[64];
} mxd_checkpoint_t;

/** 1 when a node of `network` stores a block below the v12 activation height
 *  only if its hash and its roots are those of its content. It is so where
 *  the whole stored history is known to pass that check: mainnet (read on
 *  the five validators) and devnets (new chains). The history of testnet has
 *  not been read, and one block that failed there would stop every new node
 *  from syncing; testnet keeps the previous behaviour until it is. */
int mxd_pre_v12_content_is_checked(mxd_network_type_t network);

/** 1 when a block with this hash may sit at `height` on `network`: there is
 *  no checkpoint at that height, or the hash is the checkpointed one. */
int mxd_checkpoint_allows(mxd_network_type_t network, uint32_t height, const uint8_t hash[64]);

/** Height of the last checkpoint of `network`. Returns 1 and sets *height
 *  when the network has one, 0 when it has none. */
int mxd_last_checkpoint_height(mxd_network_type_t network, uint32_t *height);

/** Number of checkpoints of `network` and the i-th of them (for start-up checks). */
uint32_t mxd_checkpoint_count(mxd_network_type_t network);
int mxd_checkpoint_get(mxd_network_type_t network, uint32_t index, mxd_checkpoint_t *out);

/** Set (hash != NULL) or clear (hash == NULL) the single devnet checkpoint (tests). */
void mxd_set_devnet_checkpoint(uint32_t height, const uint8_t hash[64]);

/**
 * Validator admission list (protocol v12, MXD-CONS-01 §3.6 rule 10 and §4.3).
 *
 * During the foundational phase the validator set is permissioned. A table
 * fixed in the binary, per network, names the addresses that may be validators
 * and the heights between which each of them is listed. Where admission is
 * restricted, a v12 block is valid only if:
 *   - every JOIN entry is for an address listed at the height of the block;
 *   - every EVICT entry is signed by a member of the committed order of the
 *     block's parent, and its target is the signer itself (a validator that
 *     leaves) or an address not listed at the height of the block.
 * The balance of a validator is not part of the rule. Adding or retiring a
 * validator is a new row, with its heights, in a binary that every validator
 * runs before the first of those heights. The phase ends with a later protocol
 * version.
 */
typedef struct {
    uint8_t  address[32];
    uint32_t from_height;     // listed from this height on
    uint32_t until_height;    // and below this one; UINT32_MAX = no end
} mxd_validator_listing_t;

/** 1 when the admission list governs the JOIN/EVICT entries of a block at
 *  `height` on `network`, 0 when admission is not restricted there. */
int mxd_validator_admission_restricted(mxd_network_type_t network, uint32_t height);

/** First height the list governs on `network`. Returns 1 and sets *height when
 *  the network restricts admission at some height, 0 when it never does. */
int mxd_validator_admission_start(mxd_network_type_t network, uint32_t *height);

/** 1 when `address` is on the admission list of `network` at `height`. */
int mxd_validator_listed(mxd_network_type_t network, uint32_t height, const uint8_t address[32]);

/** Number of rows of the list of `network` and the i-th of them. */
uint32_t mxd_validator_listing_count(mxd_network_type_t network);
int mxd_validator_listing_get(mxd_network_type_t network, uint32_t index, mxd_validator_listing_t *out);

/**
 * Devnet admission list (tests and rehearsals). Mainnet and testnet lists are
 * fixed in the binary and are not affected.
 *
 * With rows != NULL devnet admission is restricted to those rows from its v12
 * activation height (count may be 0: nobody can join); with rows == NULL the
 * restriction is lifted. Returns 0, or -1 when count exceeds
 * MXD_DEVNET_ADMISSION_MAX.
 *
 * Without a call, devnet is unrestricted unless the environment variable
 * MXD_DEVNET_ADMISSION_LIST is set when the list is first read: a
 * comma-separated list of addresses, 64 hexadecimal digits each, listed at
 * every height (an empty value restricts admission to nobody). Every node of
 * a devnet must be started with the same value.
 */
#define MXD_DEVNET_ADMISSION_MAX 64
int mxd_set_devnet_validator_admission(const mxd_validator_listing_t *rows, uint32_t count);

/**
 * Override the devnet v12 activation height (tests and activation rehearsals).
 * Mainnet and testnet heights are fixed in the binary and are not affected.
 * The build-time default is MXD_DEVNET_V12_ACTIVATION_HEIGHT (0).
 *
 * @param height Activation height for devnet; UINT32_MAX keeps devnet on v11
 */
void mxd_set_devnet_v12_activation_height(uint32_t height);

#ifdef __cplusplus
}
#endif

#endif // MXD_PROTOCOL_VERSION_H
