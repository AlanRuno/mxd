# Add test utilities
include_directories(${CMAKE_CURRENT_SOURCE_DIR})

# Add test executables
add_executable(mxd_crypto_tests
    test_crypto.c
)

add_executable(mxd_address_tests
    test_address.c
)

add_executable(mxd_blockchain_tests
    test_blockchain.c
)

add_executable(mxd_rsc_tests
    test_rsc.c
)

add_executable(mxd_transaction_tests
    test_transaction.c
)

add_executable(mxd_utxo_tests
    test_utxo.c
)

add_executable(mxd_mempool_tests
    test_mempool.c
)

target_link_libraries(mxd_crypto_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
    -Wl,--whole-archive
    ${WASM3_LIBRARIES}
    ${UVWASI_LIBRARIES}
    ${LIBUV_LIBRARIES}
    -Wl,--no-whole-archive
    m
    pthread
    dl
    rt)

target_link_libraries(mxd_address_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)

target_link_libraries(mxd_blockchain_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)

target_link_libraries(mxd_rsc_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)

target_link_libraries(mxd_transaction_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)

target_link_libraries(mxd_utxo_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)

target_link_libraries(mxd_mempool_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)

add_executable(mxd_p2p_tests
    test_p2p.c
)

target_link_libraries(mxd_p2p_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
    pthread
)

# Keepalive decision (pure) — the liveness rule behind the reconnect churn
# observed on mainnet (2026-11): busy links were torn down every timeout.
add_executable(mxd_p2p_keepalive_tests
    test_p2p_keepalive.c
)

target_link_libraries(mxd_p2p_keepalive_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
    pthread
)

add_test(NAME p2p_keepalive_tests COMMAND mxd_p2p_keepalive_tests)
set_tests_properties(p2p_keepalive_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

# PEERS reply builder (pure): capped at MXD_PEERS_PER_MESSAGE entries and
# never written past its buffer, with up to MXD_MAX_PEERS active peers.
add_executable(mxd_p2p_peers_payload_tests
    test_p2p_peers_payload.c
)

target_link_libraries(mxd_p2p_peers_payload_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
    pthread
)

add_test(NAME p2p_peers_payload_tests COMMAND mxd_p2p_peers_payload_tests)
set_tests_properties(p2p_peers_payload_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

# HTTP API responses larger than the former 16 KB response buffer (real socket).
add_executable(mxd_http_response_tests
    test_http_response.c
)

target_link_libraries(mxd_http_response_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
    pthread
)

add_test(NAME http_response_tests COMMAND mxd_http_response_tests)
set_tests_properties(http_response_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

add_executable(mxd_smart_contracts_tests
    test_smart_contracts.c
)

target_link_libraries(mxd_smart_contracts_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
    -Wl,--whole-archive
    ${WASM3_LIBRARIES}
    ${UVWASI_LIBRARIES}
    ${LIBUV_LIBRARIES}
    -Wl,--no-whole-archive
    m
    pthread
    dl
    rt)

add_test(NAME crypto_tests COMMAND mxd_crypto_tests)
set_tests_properties(crypto_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")
add_test(NAME address_tests COMMAND mxd_address_tests)
set_tests_properties(address_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")
add_test(NAME blockchain_tests COMMAND mxd_blockchain_tests)
set_tests_properties(blockchain_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")
add_test(NAME rsc_tests COMMAND mxd_rsc_tests)
set_tests_properties(rsc_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")
add_test(NAME transaction_tests COMMAND mxd_transaction_tests)
set_tests_properties(transaction_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")
add_test(NAME utxo_tests COMMAND mxd_utxo_tests)
set_tests_properties(utxo_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")
add_test(NAME mempool_tests COMMAND mxd_mempool_tests)
set_tests_properties(mempool_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")
add_test(NAME p2p_tests COMMAND mxd_p2p_tests)
set_tests_properties(p2p_tests PROPERTIES TIMEOUT 120 ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")
add_test(NAME smart_contracts_tests COMMAND mxd_smart_contracts_tests)
set_tests_properties(smart_contracts_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

add_executable(mxd_checkpoints_tests
    test_checkpoints.c
)

target_link_libraries(mxd_checkpoints_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)

add_test(NAME checkpoints_tests COMMAND mxd_checkpoints_tests)
set_tests_properties(checkpoints_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

# Fault-injection tests for the safe-by-construction consensus fixes (RISK-1
# equivocation vote book + RISK-2 deep-fork rollback) — paths the live BFT mesh
# cannot exercise. See DESIGN_consensus_safe_by_construction_2026-06-22.md.
add_executable(mxd_consensus_safety_tests
    test_consensus_safety.c
)

target_link_libraries(mxd_consensus_safety_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)

add_test(NAME consensus_safety_tests COMMAND mxd_consensus_safety_tests)
set_tests_properties(consensus_safety_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

# Protocol v11: proposer bound into the block hash, deterministic signer skip
# in the validation chain, parent continuity on append and height-index repair.
add_executable(mxd_consensus_v11_tests
    test_consensus_v11.c
)

target_link_libraries(mxd_consensus_v11_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)

add_test(NAME consensus_v11_tests COMMAND mxd_consensus_v11_tests)
set_tests_properties(consensus_v11_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

# Protocol v12: authenticated blocks, full transaction validation against a
# state view, atomic block application, bridge rules in consensus.
add_executable(mxd_consensus_v12_tests
    test_consensus_v12.c
)

target_link_libraries(mxd_consensus_v12_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)

add_test(NAME consensus_v12_tests COMMAND mxd_consensus_v12_tests)
set_tests_properties(consensus_v12_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

# The working copy of the state v12 blocks are validated against: overlay
# reads, single-batch commit, undo journal.
add_executable(mxd_state_view_tests
    test_state_view.c
)

target_link_libraries(mxd_state_view_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)

add_test(NAME state_view_tests COMMAND mxd_state_view_tests)
set_tests_properties(state_view_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

# Genesis coordination ends with the genesis block: on a node that holds
# block 0 the GENESIS_* messages neither sign, register keys nor add pending
# members; a network without block 0 still coordinates.
add_executable(mxd_genesis_gate_tests
    test_genesis_gate.c
)

target_link_libraries(mxd_genesis_gate_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)

add_test(NAME genesis_gate_tests COMMAND mxd_genesis_gate_tests)
set_tests_properties(genesis_gate_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

# GENESIS_SIGN_RESPONSE assembled by a node with an ML-DSA-87 identity
# (4627-byte signature) stays inside its buffer.
add_executable(mxd_genesis_sign_response_tests
    test_genesis_sign_response.c
)

target_link_libraries(mxd_genesis_sign_response_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)

add_test(NAME genesis_sign_response_tests COMMAND mxd_genesis_sign_response_tests)
set_tests_properties(genesis_sign_response_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

# Transactions arriving from peers: canonical tx_hash, full validation before
# the mempool, canonical serialization on relay.
add_executable(mxd_tx_admission_tests
    test_tx_admission.c
)

target_link_libraries(mxd_tx_admission_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)

add_test(NAME tx_admission_tests COMMAND mxd_tx_admission_tests)
set_tests_properties(tx_admission_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

# Proposer: every mempool transaction is re-validated and given its canonical
# tx_hash before it enters the block, one spender per input, and an own block
# that does not apply to the local state is discarded (drives the real tick).
add_executable(mxd_proposer_inclusion_tests
    test_proposer_inclusion.c
)

target_link_libraries(mxd_proposer_inclusion_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)

add_test(NAME proposer_inclusion_tests COMMAND mxd_proposer_inclusion_tests)
set_tests_properties(proposer_inclusion_tests PROPERTIES TIMEOUT 120 ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

# Proposer: a block is never built larger than one P2P message carries once
# every validator has signed it; mempool transactions that do not fit wait for
# the next block (drives the real tick with ML-DSA-87 sized payments).
add_executable(mxd_block_size_budget_tests
    test_block_size_budget.c
)

target_link_libraries(mxd_block_size_budget_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)

add_test(NAME block_size_budget_tests COMMAND mxd_block_size_budget_tests)
set_tests_properties(block_size_budget_tests PROPERTIES TIMEOUT 300 ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

# Block sync: a block received from a peer is placed in the buffer of a block
# request only while that request waits, and never in one that has ended
# (threads that send blocks against requests that begin, end and are freed).
add_executable(mxd_sync_pending_blocks_tests
    test_sync_pending_blocks.c
)

target_link_libraries(mxd_sync_pending_blocks_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
    pthread
)

add_test(NAME sync_pending_blocks_tests COMMAND mxd_sync_pending_blocks_tests)
set_tests_properties(sync_pending_blocks_tests PROPERTIES TIMEOUT 300 ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

# P2P sends: a write to a peer gives up when the peer does not read, after a
# stall limit and in any case at its budget (TCP sockets over loopback, with a
# peer that reads, never reads, reads too slowly, reads slowly but steadily,
# or has closed).
add_executable(mxd_p2p_send_budget_tests
    test_p2p_send_budget.c
)

target_link_libraries(mxd_p2p_send_budget_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
    pthread
)

add_test(NAME p2p_send_budget_tests COMMAND mxd_p2p_send_budget_tests)
set_tests_properties(p2p_send_budget_tests PROPERTIES TIMEOUT 300 ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

# P2P connection slots: a slot and its socket have one owner. A node in this
# process, plain TCP peers and a second node in a child process: a silent
# connection that gives way to a new one, a peer that never reads, one that
# reads slowly, many of them at once while other threads send, frames from
# several threads that must arrive whole, connections whose threads are busy,
# stop and start.
add_executable(mxd_p2p_connection_slots_tests
    test_p2p_connection_slots.c
)

target_link_libraries(mxd_p2p_connection_slots_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
    pthread
)

add_test(NAME p2p_connection_slots_tests COMMAND mxd_p2p_connection_slots_tests)
set_tests_properties(p2p_connection_slots_tests PROPERTIES TIMEOUT 300 SKIP_RETURN_CODE 77 ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

# Mempool policy: one pending spender per output, expiry after
# MXD_MEMPOOL_MAX_AGE_SEC (driven by the consensus tick), and entries that
# leave the mempool release all their memory.
add_executable(mxd_mempool_policy_tests
    test_mempool_policy.c
)

target_link_libraries(mxd_mempool_policy_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)

add_test(NAME mempool_policy_tests COMMAND mxd_mempool_policy_tests)
set_tests_properties(mempool_policy_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

# Fallback-proposer clock: held at zero while there is nothing to propose, so
# after an idle period only the primary proposes; a fallback takes over after
# a full slot with work pending (drives the real tick).
add_executable(mxd_proposer_timeout_tests
    test_proposer_timeout.c
)

target_link_libraries(mxd_proposer_timeout_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)

add_test(NAME proposer_timeout_tests COMMAND mxd_proposer_timeout_tests)
set_tests_properties(proposer_timeout_tests PROPERTIES TIMEOUT 120 ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

# Block signatures are verified with the algorithm of the validator's
# registered key (and only if that key has the right length), on the
# per-signature admission path and on whole-chain verification.
add_executable(mxd_validation_chain_algo_tests
    test_validation_chain_algo.c
)

target_link_libraries(mxd_validation_chain_algo_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)

add_test(NAME validation_chain_algo_tests COMMAND mxd_validation_chain_algo_tests)
set_tests_properties(validation_chain_algo_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

# Deep-fork recovery: the certification quorum is taken over the validator
# set committed locally at the common ancestor, never over what the candidate
# declares about itself.
add_executable(mxd_deep_fork_quorum_tests
    test_deep_fork_quorum.c
)

target_link_libraries(mxd_deep_fork_quorum_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)

add_test(NAME deep_fork_quorum_tests COMMAND mxd_deep_fork_quorum_tests)
set_tests_properties(deep_fork_quorum_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

# Validation-chain reconciliation: peer-chain prefix compatibility and the
# per-(height, hash) request backoff that replaced the permanent re-request
# loop observed on mainnet (2026-10/11).
add_executable(mxd_validation_reconcile_tests
    test_validation_reconcile.c
)

target_link_libraries(mxd_validation_reconcile_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)

add_test(NAME validation_reconcile_tests COMMAND mxd_validation_reconcile_tests)
set_tests_properties(validation_reconcile_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

add_executable(mxd_data_quantization_tests
    test_data_quantization.c
)

target_link_libraries(mxd_data_quantization_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)

add_test(NAME data_quantization_tests COMMAND mxd_data_quantization_tests)
set_tests_properties(data_quantization_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

add_executable(mxd_voluntary_tip_tests
    test_voluntary_tip.c
)

target_link_libraries(mxd_voluntary_tip_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)

add_test(NAME voluntary_tip_tests COMMAND mxd_voluntary_tip_tests)
set_tests_properties(voluntary_tip_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

add_executable(mxd_ntp_tests
    test_ntp.c
)

target_link_libraries(mxd_ntp_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)

add_test(NAME ntp_tests COMMAND mxd_ntp_tests)
set_tests_properties(ntp_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

add_executable(mxd_metrics_tests
    test_metrics.c
)

target_link_libraries(mxd_metrics_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)

add_test(NAME metrics_tests COMMAND mxd_metrics_tests)
set_tests_properties(metrics_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

add_executable(mxd_metrics_performance_tests
    test_metrics_performance.c
)

target_link_libraries(mxd_metrics_performance_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
    pthread
)

add_test(NAME metrics_performance_tests COMMAND mxd_metrics_performance_tests)
set_tests_properties(metrics_performance_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

add_executable(mxd_enhanced_consensus_tests
    test_enhanced_consensus.c
)

target_link_libraries(mxd_enhanced_consensus_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)

add_test(NAME enhanced_consensus_tests COMMAND mxd_enhanced_consensus_tests)
set_tests_properties(enhanced_consensus_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

add_executable(mxd_dht_tests
    test_dht.c
)

target_link_libraries(mxd_dht_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
    pthread
)

add_test(NAME dht_tests COMMAND mxd_dht_tests)
set_tests_properties(dht_tests PROPERTIES TIMEOUT 120 ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

# Basic node setup test
add_executable(mxd_basic_node_setup_test
    basic_node_setup_test.c
)

target_link_libraries(mxd_basic_node_setup_test
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
    pthread
)

add_test(NAME basic_node_setup_tests COMMAND mxd_basic_node_setup_test)
set_tests_properties(basic_node_setup_tests PROPERTIES TIMEOUT 120 ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

# Test node daemon helper
add_executable(mxd_test_node_daemon
    support/test_node_daemon.c
)

target_link_libraries(mxd_test_node_daemon
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
    pthread
)

# Node network test
add_executable(mxd_node_network_test
    node_network_test.c
)

target_link_libraries(mxd_node_network_test
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
    pthread
)

add_test(NAME node_network_tests COMMAND mxd_node_network_test)
set_tests_properties(node_network_tests PROPERTIES TIMEOUT 120 ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=1")

# Blockchain data test
add_executable(mxd_blockchain_data_test
    blockchain_data_test.c
)

target_link_libraries(mxd_blockchain_data_test
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
    pthread
)

add_test(NAME blockchain_data_tests COMMAND mxd_blockchain_data_test)
set_tests_properties(blockchain_data_tests PROPERTIES TIMEOUT 120 ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

# Mining validation test
add_executable(mxd_mining_validation_test
    mining_validation_test.c
)

target_link_libraries(mxd_mining_validation_test
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
    pthread
)

add_test(NAME mining_validation_tests COMMAND mxd_mining_validation_test)
set_tests_properties(mining_validation_tests PROPERTIES TIMEOUT 120 ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

# Integration test
add_executable(mxd_integration_test
    integration_test.c
)

target_link_libraries(mxd_integration_test
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
    pthread
)

add_test(NAME integration_tests COMMAND mxd_integration_test)
set_tests_properties(integration_tests PROPERTIES TIMEOUT 120 ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

# Validation Chain Network test
add_executable(mxd_validation_chain_test
    test_validation_chain.c
)

target_link_libraries(mxd_validation_chain_test
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
    pthread
)

add_test(NAME validation_chain_tests COMMAND mxd_validation_chain_test)
set_tests_properties(validation_chain_tests PROPERTIES TIMEOUT 120 ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

# Comprehensive Dilithium5 test
add_executable(mxd_dilithium5_comprehensive_test
    test_dilithium5_comprehensive.c
)

target_link_libraries(mxd_dilithium5_comprehensive_test
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
    pthread
)

add_test(NAME dilithium5_comprehensive_tests COMMAND mxd_dilithium5_comprehensive_test)
set_tests_properties(dilithium5_comprehensive_tests PROPERTIES TIMEOUT 120 ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

# Mixed algorithms integration test
add_executable(mxd_mixed_algorithms_test
    test_mixed_algorithms.c
)

target_link_libraries(mxd_mixed_algorithms_test
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
    pthread
)

add_test(NAME mixed_algorithms_tests COMMAND mxd_mixed_algorithms_test)
set_tests_properties(mixed_algorithms_tests PROPERTIES TIMEOUT 120 ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

# Stress test with 100 transactions
add_executable(mxd_stress_test_100tx
    stress_test_100tx.c
)

target_link_libraries(mxd_stress_test_100tx
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
    pthread
)

add_test(NAME stress_test_100tx COMMAND mxd_stress_test_100tx)
set_tests_properties(stress_test_100tx PROPERTIES TIMEOUT 300 ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

# Validator management test
add_executable(mxd_validator_management_test
    test_validator_management.c
)

target_link_libraries(mxd_validator_management_test
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
    pthread
)

add_test(NAME validator_management_tests COMMAND mxd_validator_management_test)
set_tests_properties(validator_management_tests PROPERTIES TIMEOUT 120 ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

add_executable(mxd_bip39_tests
    test_bip39.c
)

target_link_libraries(mxd_bip39_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)

add_test(NAME bip39_tests COMMAND mxd_bip39_tests)
set_tests_properties(bip39_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

add_executable(mxd_slip10_tests
    test_slip10.c
)

target_link_libraries(mxd_slip10_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)

add_test(NAME slip10_tests COMMAND mxd_slip10_tests)
set_tests_properties(slip10_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

add_executable(mxd_wallet_v2_tests
    test_wallet_v2.c
)

target_link_libraries(mxd_wallet_v2_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)

add_test(NAME wallet_v2_tests COMMAND mxd_wallet_v2_tests)
set_tests_properties(wallet_v2_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

add_executable(mxd_pq01_tests
    test_pq01.c
)

target_link_libraries(mxd_pq01_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
    mldsa
)

add_test(NAME pq01_tests COMMAND mxd_pq01_tests)
set_tests_properties(pq01_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

# -----------------------------------------------------------------------
# Task 9.2: Integration test — C library reproduces its own MXD-NN vectors
# -----------------------------------------------------------------------
add_executable(mxd_against_vectors_tests
    test_against_vectors.c
)

# MXD_TEST_VECTORS_DIR points to docs/standards/ in the source tree so the
# test binary can locate the JSON files regardless of where ctest runs.
target_compile_definitions(mxd_against_vectors_tests PRIVATE
    MXD_TEST_VECTORS_DIR="${CMAKE_SOURCE_DIR}/docs/standards"
)

target_link_libraries(mxd_against_vectors_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
    mldsa
)

add_test(NAME against_vectors_tests COMMAND mxd_against_vectors_tests)
set_tests_properties(against_vectors_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

# -----------------------------------------------------------------------
# v7 cascade tests (M6-1 / L6-2 / L6-3 / L6-4 / L6-5)
# -----------------------------------------------------------------------
add_executable(mxd_addr32_algoid_flip_tests
    test_addr32_algoid_flip.c
)
target_link_libraries(mxd_addr32_algoid_flip_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)
add_test(NAME addr32_algoid_flip_tests COMMAND mxd_addr32_algoid_flip_tests)
set_tests_properties(addr32_algoid_flip_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

add_executable(mxd_v7_chain_id_tests
    test_v7_chain_id.c
)
target_link_libraries(mxd_v7_chain_id_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)
add_test(NAME v7_chain_id_tests COMMAND mxd_v7_chain_id_tests)
set_tests_properties(v7_chain_id_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

add_executable(mxd_block_deserialize_tests
    test_block_deserialize.c
)
target_link_libraries(mxd_block_deserialize_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)
add_test(NAME block_deserialize_tests COMMAND mxd_block_deserialize_tests)
set_tests_properties(block_deserialize_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

add_executable(mxd_v7_domain_tags_tests
    test_v7_domain_tags.c
)
target_link_libraries(mxd_v7_domain_tags_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)
add_test(NAME v7_domain_tags_tests COMMAND mxd_v7_domain_tags_tests)
set_tests_properties(v7_domain_tags_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

# -----------------------------------------------------------------------
# v7.1 fork-choice + reorg tests
# -----------------------------------------------------------------------
add_executable(mxd_fork_choice_tests
    test_fork_choice.c
)
target_link_libraries(mxd_fork_choice_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)
add_test(NAME fork_choice_tests COMMAND mxd_fork_choice_tests)
set_tests_properties(fork_choice_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")

add_executable(mxd_reorg_tests
    test_reorg.c
)
target_link_libraries(mxd_reorg_tests
    mxd
    ${OPENSSL_LIBRARIES}
    sodium
)
add_test(NAME reorg_tests COMMAND mxd_reorg_tests)
set_tests_properties(reorg_tests PROPERTIES ENVIRONMENT "MXD_ENABLE_PEER_CONNECTOR=0")
