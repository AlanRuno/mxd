#include "../include/mxd_protocol_version.h"
#include "../include/mxd_logging.h"
#include "../include/mxd_config.h"
#include <string.h>
#include <stdint.h>
#include <stdlib.h>
#include <pthread.h>

// Devnet activates v12 from genesis unless the build (or a test, through
// mxd_set_devnet_v12_activation_height) says otherwise: a later height lets a
// local network rehearse the activation crossing with mixed binaries.
#ifndef MXD_DEVNET_V12_ACTIVATION_HEIGHT
#define MXD_DEVNET_V12_ACTIVATION_HEIGHT 0
#endif
static uint32_t devnet_v12_activation_height = MXD_DEVNET_V12_ACTIVATION_HEIGHT;
static int devnet_v12_activation_decided = 0;   // by a call, or by the first read of the environment

// MXD_DEVNET_V12_ACTIVATION_HEIGHT in the environment (decimal), read once on
// devnet: a network of containers sets its activation height without a
// rebuild. Every node must be started with the same value. A real genesis
// commits no validator order, so a devnet created by the node itself needs 2
// or more: block 1 is produced under the previous rules and commits the order
// block 2 is judged against.
static void devnet_v12_activation_from_env(void) {
    devnet_v12_activation_decided = 1;
    const char *env = getenv("MXD_DEVNET_V12_ACTIVATION_HEIGHT");
    if (!env || !*env) {
        return;
    }
    char *end = NULL;
    unsigned long value = strtoul(env, &end, 10);
    if (end && *end == '\0' && value <= UINT32_MAX) {
        devnet_v12_activation_height = (uint32_t)value;
    }
}

// Static network type (can be overridden for testing)
// SECURITY FIX: Default to TESTNET for GCP testnet nodes
static mxd_network_type_t current_network = MXD_NETWORK_TESTNET;

// Activation heights for each network
// Note: v6 (addr32 validator identity, block-format change) and v7 (domain-tag
// cascade + SHA-512 chain_id) each require a fresh-genesis restart on all
// networks because the wire format changes.
// v8 is the Phase 3 EVICT block-field. Mainnet is gated FUTURE — operators
// MUST replace UINT32_MAX with a coordinated activation height ≥ current_tip
// + ~1000 blocks before deploying the v8 binary. Until that's set, mainnet
// proposers continue producing v7 blocks and v8 EVICT entries are not
// emitted (the wire format stays backwards-compatible). Testnet and devnet
// run v8 from genesis.
static const mxd_activation_heights_t MAINNET_HEIGHTS = {
    .v2_activation_height = 0,       // v2 from genesis (fresh mainnet)
    .v3_activation_height = 0,       // v3 from genesis (bridge support from block 0)
    .v4_activation_height = 0,       // v4 from genesis (on-chain validator scoring)
    .v5_activation_height = 0,       // v5 from genesis
    .v6_activation_height = 0,       // v6 from genesis (addr32 identity migration)
    .v7_activation_height = 0,       // v7 from genesis (domain-tag cascade)
    .v8_activation_height = 20,      // v8 activates at h=20 (was 100). PQ validator rotation 2026-10-07: mainnet tip h=15, dormant
                                     // (blocks only on demand); the v8 pair MUST be on all 5 validators before any new block is produced.
    .v9_activation_height = 30,      // v9: evicted validators leave the committed order (2026-10-09, tip h=27; v9 pair on all 5 before h=30)
    .v10_activation_height = 52,     // v10: JOIN admits only Dilithium5 (2026-10-11, tip h=46; all 5 validators already ML-DSA-87)
    .v11_activation_height = 60,     // v11: proposer_id in the block hash + deterministic signer skip (2026-11, tip h=53; v11 pair on all 5 before h=60)
    .v12_activation_height = 60      // v12: activates together with v11 (2026-12, tip h=53): blocks 54..59 stay v10, block 60 is the
                                     // first v12 block and no v11-only block is ever produced. The v12 pair MUST be on all 5
                                     // validators before h=60; if the tip is above 55 when the pair is built, move this to tip + 8.
};

static const mxd_activation_heights_t TESTNET_HEIGHTS = {
    .v2_activation_height = 1000,    // v2 activated at height 1,000 (historical)
    .v3_activation_height = 5000,    // v3 will activate at height 5,000 (near future)
    .v4_activation_height = 0,       // v4 from genesis (fresh testnet deploy)
    .v5_activation_height = 0,       // v5 from genesis on fresh testnet
    .v6_activation_height = 0,       // v6 from genesis on fresh testnet
    .v7_activation_height = 0,       // v7 from genesis on fresh testnet
    .v8_activation_height = 55,      // v8 retry: integrated auto-EVICT into auto-join thread (chain at h=48; 7 blocks margin)
    .v9_activation_height = 37970,   // v9 rehearsal (chain at h=37,956 on 2026-10-09)
    .v10_activation_height = 37980,  // v10 rehearsal (chain at h=37,974 on 2026-10-09)
    .v11_activation_height = 37990,  // v11 rehearsal (chain at h=37,986 on 2026-11-04)
    .v12_activation_height = 38100   // v12 rehearsal (nodes powered off since 2026-11; re-check the tip before restarting them)
};

static const mxd_activation_heights_t DEVNET_HEIGHTS = {
    .v2_activation_height = 0,       // v2 from genesis
    .v3_activation_height = 0,       // v3 from genesis (for development)
    .v4_activation_height = 0,       // v4 from genesis (for development)
    .v5_activation_height = 0,       // v5 from genesis (for development)
    .v6_activation_height = 0,       // v6 from genesis (for development)
    .v7_activation_height = 0,       // v7 from genesis (for development)
    .v8_activation_height = 0,       // v8 from genesis (for development)
    .v9_activation_height = 0,       // v9 from genesis (for development)
    .v10_activation_height = 0,      // v10 from genesis (for development; genesis block itself is exempt)
    .v11_activation_height = 0,      // v11 from genesis (for development)
    .v12_activation_height = MXD_DEVNET_V12_ACTIVATION_HEIGHT  // replaced at run time by devnet_v12_activation_height
};

// Get activation heights for a specific network
mxd_activation_heights_t mxd_get_activation_heights(mxd_network_type_t network) {
    switch (network) {
        case MXD_NETWORK_MAINNET:
            return MAINNET_HEIGHTS;
        case MXD_NETWORK_TESTNET:
            return TESTNET_HEIGHTS;
        case MXD_NETWORK_DEVNET: {
            mxd_activation_heights_t heights = DEVNET_HEIGHTS;
            if (!devnet_v12_activation_decided) {
                devnet_v12_activation_from_env();
            }
            heights.v12_activation_height = devnet_v12_activation_height;
            return heights;
        }
        default:
            // SECURITY FIX: Don't log during early init - logging may not be ready
            // Just return safe default (TESTNET)
            return TESTNET_HEIGHTS;
    }
}

// Get the required protocol version for a given block height
uint32_t mxd_get_required_protocol_version(uint32_t height, mxd_network_type_t network) {
    mxd_activation_heights_t heights = mxd_get_activation_heights(network);

    // Determine version based on activation heights (highest first)
    if (height >= heights.v12_activation_height) {
        return MXD_PROTOCOL_VERSION_12;
    } else if (height >= heights.v11_activation_height) {
        return MXD_PROTOCOL_VERSION_11;
    } else if (height >= heights.v10_activation_height) {
        return MXD_PROTOCOL_VERSION_10;
    } else if (height >= heights.v9_activation_height) {
        return MXD_PROTOCOL_VERSION_9;
    } else if (height >= heights.v8_activation_height) {
        return MXD_PROTOCOL_VERSION_8;
    } else if (height >= heights.v7_activation_height) {
        return MXD_PROTOCOL_VERSION_7;
    } else if (height >= heights.v6_activation_height) {
        return MXD_PROTOCOL_VERSION_6;
    } else if (height >= heights.v5_activation_height) {
        return MXD_PROTOCOL_VERSION_5;
    } else if (height >= heights.v4_activation_height) {
        return MXD_PROTOCOL_VERSION_4;
    } else if (height >= heights.v3_activation_height) {
        return MXD_PROTOCOL_VERSION_3;
    } else if (height >= heights.v2_activation_height) {
        return MXD_PROTOCOL_VERSION_2;
    } else {
        return MXD_PROTOCOL_VERSION_1;
    }
}

// Check if a block version is valid for its height
int mxd_is_valid_block_version(uint32_t block_version, uint32_t height,
                                mxd_network_type_t network) {
    uint32_t required_version = mxd_get_required_protocol_version(height, network);

    // Block must use the required version for its height
    // We allow exact match only (no forward/backward compatibility during migration)
    if (block_version != required_version) {
        // SECURITY FIX: Don't log during early init - just return failure
        // Logging will happen in calling function if needed
        return 0;
    }

    return 1;
}

// Get network type from configuration
mxd_network_type_t mxd_get_network_type(void) {
    const mxd_config_t* config = mxd_get_config();

    if (!config) {
        // SECURITY FIX: Early initialization - config not loaded yet
        // Don't use MXD_LOG here - logging may not be initialized
        // Return safe default (TESTNET for GCP testnet nodes)
        return current_network;
    }

    // SECURITY FIX: Actually parse config->network_type field
    // Config has char network_type[32] field with "mainnet" or "testnet"
    if (strcmp(config->network_type, "mainnet") == 0) {
        return MXD_NETWORK_MAINNET;
    } else if (strcmp(config->network_type, "testnet") == 0) {
        return MXD_NETWORK_TESTNET;
    } else if (strcmp(config->network_type, "devnet") == 0) {
        return MXD_NETWORK_DEVNET;
    }

    // Fallback to current_network if parsing fails
    return current_network;
}

// Set network type (for testing purposes)
void mxd_set_network_type(mxd_network_type_t network) {
    if (network > MXD_NETWORK_DEVNET) {
        // SECURITY FIX: Don't log during early init - just return
        return;
    }

    // SECURITY FIX: Don't log during early init - just set the value
    current_network = network;
}

int mxd_v12_applies(uint32_t height) {
    if (height == 0) {
        return 0;
    }
    mxd_activation_heights_t heights = mxd_get_activation_heights(mxd_get_network_type());
    return height >= heights.v12_activation_height ? 1 : 0;
}

void mxd_set_devnet_v12_activation_height(uint32_t height) {
    devnet_v12_activation_decided = 1;
    devnet_v12_activation_height = height;
}

// ---------------------------------------------------------------------------
// Bridge parameters in consensus (v12).
//
// Amounts are in base units (1 MXD = 10^8). A table per network, each row in
// force from its height on, so raising a cap later is a new row with its
// activation height and a coordinated upgrade, not new logic.
//
// The per-day cap on the MXD side MUST stay at or above the daily cap of the
// bridge contract on the source chain: a deposit the contract lets through
// and this cap does not is burned there and cannot be minted here until a
// binary with a higher cap is active.
// ---------------------------------------------------------------------------
#define MXD_BASE_UNITS_PER_MXD 100000000ULL
#define MXD_MAX_TOTAL_SUPPLY   ((uint64_t)INT64_MAX)   /* limit of the supply arithmetic, not an economic figure */

typedef struct {
    uint32_t from_height;
    mxd_bridge_limits_t limits;
} bridge_limits_row_t;

static const bridge_limits_row_t MAINNET_BRIDGE_LIMITS[] = {
    { 0, { 100000ULL * MXD_BASE_UNITS_PER_MXD,    // 100,000 MXD per mint
           100000ULL * MXD_BASE_UNITS_PER_MXD,    // 100,000 MXD per UTC day
           MXD_MAX_TOTAL_SUPPLY } },
};

static const bridge_limits_row_t TESTNET_BRIDGE_LIMITS[] = {
    { 0, { 0, 0, MXD_MAX_TOTAL_SUPPLY } },
};

static mxd_bridge_limits_t devnet_bridge_limits = { 0, 0, MXD_MAX_TOTAL_SUPPLY };

static mxd_bridge_limits_t limits_at(const bridge_limits_row_t *rows, size_t count, uint32_t height) {
    mxd_bridge_limits_t out = rows[0].limits;
    for (size_t i = 0; i < count; i++) {
        if (height >= rows[i].from_height) {
            out = rows[i].limits;
        }
    }
    return out;
}

mxd_bridge_limits_t mxd_get_bridge_limits(mxd_network_type_t network, uint32_t height) {
    switch (network) {
        case MXD_NETWORK_MAINNET:
            return limits_at(MAINNET_BRIDGE_LIMITS,
                             sizeof(MAINNET_BRIDGE_LIMITS) / sizeof(MAINNET_BRIDGE_LIMITS[0]), height);
        case MXD_NETWORK_DEVNET:
            return devnet_bridge_limits;
        case MXD_NETWORK_TESTNET:
        default:
            return limits_at(TESTNET_BRIDGE_LIMITS,
                             sizeof(TESTNET_BRIDGE_LIMITS) / sizeof(TESTNET_BRIDGE_LIMITS[0]), height);
    }
}

int mxd_bridge_source_chain_allowed(mxd_network_type_t network, uint32_t source_chain_id) {
    switch (network) {
        case MXD_NETWORK_MAINNET:
            return source_chain_id == 56;
        case MXD_NETWORK_TESTNET:
            return source_chain_id == 97;
        case MXD_NETWORK_DEVNET:
            return source_chain_id == 56 || source_chain_id == 97;
        default:
            return 0;
    }
}

void mxd_set_devnet_bridge_limits(uint64_t max_per_mint, uint64_t max_per_day) {
    devnet_bridge_limits.max_per_mint = max_per_mint;
    devnet_bridge_limits.max_per_day = max_per_day;
}

// ---------------------------------------------------------------------------
// Checkpoints.
//
// MAINNET: one entry, block 53, the tip of the chain when the v12 pair was
// prepared. The hash was read on 2026-12-03 from copies of the databases of
// the five validators and from the five live nodes; all ten gave the same.
// Several blocks between heights 16 and 47 are stored with fewer signatures
// than a quorum (a validator was offline while the chain could not skip a
// signer). The signatures of a block are not part of its hash: each node
// keeps its own list, and a block below the activation height can still
// gain one. What the checkpoint makes final is the block itself: nothing at
// or below it can be replaced, and a node syncing from genesis only accepts
// the history that leads to it.
// A block produced after this one and before the pair is built gets its own
// row: read its hash from the five validators, compare, and add the row.
// A checkpoint whose hash is all zeros is refused at start-up: it is a row
// somebody forgot to fill.
// ---------------------------------------------------------------------------
// Rows go ABOVE the terminator. The number of checkpoints is taken from the
// table (rows before the terminator), so a row that is added counts without
// touching anything else, and the terminator itself is never a checkpoint.
#define MXD_CHECKPOINT_END { UINT32_MAX, { 0 } }

static const mxd_checkpoint_t MAINNET_CHECKPOINTS[] = {
    { 53, {
        0x65, 0xd0, 0x6e, 0x8d, 0x2d, 0x99, 0x33, 0xef,
        0xba, 0x0b, 0xf0, 0x7d, 0x04, 0xfb, 0x3a, 0xee,
        0xd8, 0x6e, 0xfd, 0xca, 0xc4, 0x21, 0xa4, 0x6c,
        0x63, 0xcc, 0x29, 0x1e, 0xfa, 0xbc, 0xff, 0x91,
        0x52, 0xd2, 0x9a, 0x1d, 0x8f, 0x81, 0x44, 0x18,
        0x53, 0x6a, 0x6e, 0xaa, 0x55, 0xf7, 0xc1, 0xaf,
        0x72, 0x2c, 0x74, 0x45, 0x1e, 0x03, 0x1f, 0x17,
        0x08, 0x24, 0x9f, 0x2b, 0x69, 0xcd, 0x77, 0x06,
    } },
    MXD_CHECKPOINT_END,
};

static const mxd_checkpoint_t TESTNET_CHECKPOINTS[] = {
    MXD_CHECKPOINT_END,
};

static uint32_t checkpoint_rows(const mxd_checkpoint_t *table) {
    uint32_t n = 0;
    while (table[n].height != UINT32_MAX) n++;
    return n;
}

static mxd_checkpoint_t devnet_checkpoint;
static uint32_t devnet_checkpoint_count = 0;

static const mxd_checkpoint_t *checkpoints_of(mxd_network_type_t network, uint32_t *count) {
    switch (network) {
        case MXD_NETWORK_MAINNET:
            *count = checkpoint_rows(MAINNET_CHECKPOINTS);
            return MAINNET_CHECKPOINTS;
        case MXD_NETWORK_DEVNET:
            *count = devnet_checkpoint_count;
            return &devnet_checkpoint;
        case MXD_NETWORK_TESTNET:
        default:
            *count = checkpoint_rows(TESTNET_CHECKPOINTS);
            return TESTNET_CHECKPOINTS;
    }
}

int mxd_pre_v12_content_is_checked(mxd_network_type_t network) {
    return network == MXD_NETWORK_MAINNET || network == MXD_NETWORK_DEVNET;
}

int mxd_checkpoint_allows(mxd_network_type_t network, uint32_t height, const uint8_t hash[64]) {
    uint32_t count = 0;
    const mxd_checkpoint_t *table = checkpoints_of(network, &count);
    for (uint32_t i = 0; i < count; i++) {
        if (table[i].height == height) {
            return (hash != NULL && memcmp(table[i].hash, hash, 64) == 0) ? 1 : 0;
        }
    }
    return 1;
}

int mxd_last_checkpoint_height(mxd_network_type_t network, uint32_t *height) {
    uint32_t count = 0;
    const mxd_checkpoint_t *table = checkpoints_of(network, &count);
    if (count == 0 || !height) {
        return 0;
    }
    uint32_t last = table[0].height;
    for (uint32_t i = 1; i < count; i++) {
        if (table[i].height > last) last = table[i].height;
    }
    *height = last;
    return 1;
}

uint32_t mxd_checkpoint_count(mxd_network_type_t network) {
    uint32_t count = 0;
    (void)checkpoints_of(network, &count);
    return count;
}

int mxd_checkpoint_get(mxd_network_type_t network, uint32_t index, mxd_checkpoint_t *out) {
    uint32_t count = 0;
    const mxd_checkpoint_t *table = checkpoints_of(network, &count);
    if (!out || index >= count) {
        return -1;
    }
    *out = table[index];
    return 0;
}

void mxd_set_devnet_checkpoint(uint32_t height, const uint8_t hash[64]) {
    if (!hash) {
        devnet_checkpoint_count = 0;
        return;
    }
    devnet_checkpoint.height = height;
    memcpy(devnet_checkpoint.hash, hash, 64);
    devnet_checkpoint_count = 1;
}

// ---------------------------------------------------------------------------
// Validator admission list (v12, foundational phase).
//
// A row lists one address between two heights. Adding a validator is a new
// row whose from_height is in the future; retiring one is setting the
// until_height of its row. Either way the binary must be on every validator
// before that height, and rows that already governed a block are never
// edited: they are what makes the JOIN entries of the stored chain valid.
//
// MAINNET: admission is restricted from the v12 activation height to the
// rows of MAINNET_ADMISSION below. A row is
//     { { 0x.., 0x.., ... 32 bytes ... }, from_height, until_height },
// With no row no address could JOIN and no validator would be protected (any
// member of the committed order could evict any other): a node of a network
// that restricts admission refuses to start with an empty list. The node
// compares the list with the committed order at start-up and says which
// validators are not on it.
//
// TESTNET: not restricted. Its validators are not in the source; restricting
// it means filling the table and setting TESTNET_ADMISSION_RESTRICTED.
// ---------------------------------------------------------------------------
// Rows go ABOVE the terminator; the number of rows is taken from the table.
#define MXD_ADMISSION_END { { 0 }, UINT32_MAX, 0 }

// The five validators of mainnet (founder's decision of 2026-12-03: these
// five and no other), listed from height 0 with no end. The addresses are the
// `address` field of GET /validators, read on 2026-12-03 from each of the five
// nodes, which returned the same list. That list is the validator table each
// node keeps in memory. It has NOT been compared with the order the tip
// commits in its validator_scores, which the public API does not expose:
// before the pair is built, run this binary on a copy of a validator's
// database and read its start-up report, which names every validator of the
// committed order that is not listed here and every listed address that is
// not in that order.
static const mxd_validator_listing_t MAINNET_ADMISSION[] = {
    { {   /* 5094eb9aea907229a120fe83b305e3f9a7fc6b58a633674a15b391660ec6d628 */
        0x50, 0x94, 0xeb, 0x9a, 0xea, 0x90, 0x72, 0x29,
        0xa1, 0x20, 0xfe, 0x83, 0xb3, 0x05, 0xe3, 0xf9,
        0xa7, 0xfc, 0x6b, 0x58, 0xa6, 0x33, 0x67, 0x4a,
        0x15, 0xb3, 0x91, 0x66, 0x0e, 0xc6, 0xd6, 0x28,
      }, 0, UINT32_MAX },
    { {   /* b935948de62ffa56c76dde05e7991dbde98aa7710596776117486afbc6bd4b16 */
        0xb9, 0x35, 0x94, 0x8d, 0xe6, 0x2f, 0xfa, 0x56,
        0xc7, 0x6d, 0xde, 0x05, 0xe7, 0x99, 0x1d, 0xbd,
        0xe9, 0x8a, 0xa7, 0x71, 0x05, 0x96, 0x77, 0x61,
        0x17, 0x48, 0x6a, 0xfb, 0xc6, 0xbd, 0x4b, 0x16,
      }, 0, UINT32_MAX },
    { {   /* c640dbebf5b7eeb2bba126d5643432294a8431fad571b52a9dfdc8abb0a2ed56 */
        0xc6, 0x40, 0xdb, 0xeb, 0xf5, 0xb7, 0xee, 0xb2,
        0xbb, 0xa1, 0x26, 0xd5, 0x64, 0x34, 0x32, 0x29,
        0x4a, 0x84, 0x31, 0xfa, 0xd5, 0x71, 0xb5, 0x2a,
        0x9d, 0xfd, 0xc8, 0xab, 0xb0, 0xa2, 0xed, 0x56,
      }, 0, UINT32_MAX },
    { {   /* dd148d3d7defb2a1220a8c2b1b9e8c7596d98576b1f292ebdcbe85c5860e5713 */
        0xdd, 0x14, 0x8d, 0x3d, 0x7d, 0xef, 0xb2, 0xa1,
        0x22, 0x0a, 0x8c, 0x2b, 0x1b, 0x9e, 0x8c, 0x75,
        0x96, 0xd9, 0x85, 0x76, 0xb1, 0xf2, 0x92, 0xeb,
        0xdc, 0xbe, 0x85, 0xc5, 0x86, 0x0e, 0x57, 0x13,
      }, 0, UINT32_MAX },
    { {   /* f30fd352d961560b280ed03fa7ae67f20f74ed18704936c188d8ba2e02756c65 */
        0xf3, 0x0f, 0xd3, 0x52, 0xd9, 0x61, 0x56, 0x0b,
        0x28, 0x0e, 0xd0, 0x3f, 0xa7, 0xae, 0x67, 0xf2,
        0x0f, 0x74, 0xed, 0x18, 0x70, 0x49, 0x36, 0xc1,
        0x88, 0xd8, 0xba, 0x2e, 0x02, 0x75, 0x6c, 0x65,
      }, 0, UINT32_MAX },
    MXD_ADMISSION_END,
};
static const int MAINNET_ADMISSION_RESTRICTED = 1;

static const mxd_validator_listing_t TESTNET_ADMISSION[] = {
    MXD_ADMISSION_END,
};
static const int TESTNET_ADMISSION_RESTRICTED = 0;

static uint32_t admission_rows(const mxd_validator_listing_t *table) {
    uint32_t n = 0;
    while (!(table[n].from_height == UINT32_MAX && table[n].until_height == 0)) n++;
    return n;
}

static mxd_validator_listing_t devnet_admission[MXD_DEVNET_ADMISSION_MAX];
static uint32_t devnet_admission_count = 0;
static int devnet_admission_restricted = 0;
static int devnet_admission_decided = 0;   // set by a call or by the first read of the environment
static pthread_mutex_t devnet_admission_mutex = PTHREAD_MUTEX_INITIALIZER;

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// MXD_DEVNET_ADMISSION_LIST, read once. A token that is not 64 hexadecimal
// digits is skipped; the start-up report prints what the node ended up with.
// Called with devnet_admission_mutex held.
static void devnet_admission_from_env(void) {
    devnet_admission_decided = 1;
    const char *env = getenv("MXD_DEVNET_ADMISSION_LIST");
    if (!env) {
        return;
    }
    devnet_admission_restricted = 1;
    devnet_admission_count = 0;
    const char *p = env;
    while (*p && devnet_admission_count < MXD_DEVNET_ADMISSION_MAX) {
        while (*p == ',' || *p == ' ') p++;
        size_t len = 0;
        while (p[len] && p[len] != ',' && p[len] != ' ') len++;
        if (len == 64) {
            mxd_validator_listing_t row;
            int ok = 1;
            for (size_t i = 0; i < 32; i++) {
                int hi = hex_nibble(p[2 * i]);
                int lo = hex_nibble(p[2 * i + 1]);
                if (hi < 0 || lo < 0) { ok = 0; break; }
                row.address[i] = (uint8_t)((hi << 4) | lo);
            }
            if (ok) {
                row.from_height = 0;
                row.until_height = UINT32_MAX;
                devnet_admission[devnet_admission_count++] = row;
            }
        }
        p += len;
    }
}

int mxd_set_devnet_validator_admission(const mxd_validator_listing_t *rows, uint32_t count) {
    if (rows && count > MXD_DEVNET_ADMISSION_MAX) {
        return -1;
    }
    pthread_mutex_lock(&devnet_admission_mutex);
    devnet_admission_decided = 1;
    devnet_admission_restricted = rows ? 1 : 0;
    devnet_admission_count = rows ? count : 0;
    if (rows && count > 0) {
        memcpy(devnet_admission, rows, (size_t)count * sizeof(rows[0]));
    }
    pthread_mutex_unlock(&devnet_admission_mutex);
    return 0;
}

// The fixed tables are immutable and the devnet one only changes at its first
// read or between tests, so the readers below take a pointer.
static const mxd_validator_listing_t *admission_of(mxd_network_type_t network, uint32_t *count,
                                                   int *restricted) {
    switch (network) {
        case MXD_NETWORK_MAINNET:
            *count = admission_rows(MAINNET_ADMISSION);
            *restricted = MAINNET_ADMISSION_RESTRICTED;
            return MAINNET_ADMISSION;
        case MXD_NETWORK_DEVNET:
            pthread_mutex_lock(&devnet_admission_mutex);
            if (!devnet_admission_decided) {
                devnet_admission_from_env();
            }
            *count = devnet_admission_count;
            *restricted = devnet_admission_restricted;
            pthread_mutex_unlock(&devnet_admission_mutex);
            return devnet_admission;
        case MXD_NETWORK_TESTNET:
        default:
            *count = admission_rows(TESTNET_ADMISSION);
            *restricted = TESTNET_ADMISSION_RESTRICTED;
            return TESTNET_ADMISSION;
    }
}

int mxd_validator_admission_start(mxd_network_type_t network, uint32_t *height) {
    uint32_t count = 0;
    int restricted = 0;
    (void)admission_of(network, &count, &restricted);
    if (!restricted) {
        return 0;
    }
    // The list is a v12 rule: it starts with v12 and never governs genesis.
    uint32_t start = mxd_get_activation_heights(network).v12_activation_height;
    if (start == UINT32_MAX) {
        return 0;
    }
    if (start == 0) {
        start = 1;
    }
    if (height) {
        *height = start;
    }
    return 1;
}

int mxd_validator_admission_restricted(mxd_network_type_t network, uint32_t height) {
    uint32_t start = 0;
    return (mxd_validator_admission_start(network, &start) && height >= start) ? 1 : 0;
}

int mxd_validator_listed(mxd_network_type_t network, uint32_t height, const uint8_t address[32]) {
    if (!address) {
        return 0;
    }
    uint32_t count = 0;
    int restricted = 0;
    const mxd_validator_listing_t *rows = admission_of(network, &count, &restricted);
    for (uint32_t i = 0; i < count; i++) {
        if (height >= rows[i].from_height &&
            (rows[i].until_height == UINT32_MAX || height < rows[i].until_height) &&
            memcmp(rows[i].address, address, 32) == 0) {
            return 1;
        }
    }
    return 0;
}

uint32_t mxd_validator_listing_count(mxd_network_type_t network) {
    uint32_t count = 0;
    int restricted = 0;
    (void)admission_of(network, &count, &restricted);
    return count;
}

int mxd_validator_listing_get(mxd_network_type_t network, uint32_t index, mxd_validator_listing_t *out) {
    uint32_t count = 0;
    int restricted = 0;
    const mxd_validator_listing_t *rows = admission_of(network, &count, &restricted);
    if (!out || index >= count) {
        return -1;
    }
    *out = rows[index];
    return 0;
}
