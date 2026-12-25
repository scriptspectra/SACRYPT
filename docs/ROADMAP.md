# SACRYPT — Master Engineering Checklist

**A Modular, Distributed Proof-of-Work Blockchain**
Building an independently operating, multi-node blockchain from first principles.

> Last verified status: **6 / 61 milestones completed** (`237` passing tests).

---

## Part 1 — Blockchain Core
The fundamental data structures and rules of the blockchain.
- [x] Block and block headers (`sacrypt/core/block.py` — v0.1; to be upgraded with Merkle root & binary layout)
- [x] Cryptographic hashing (SHA-256 deterministic hashing; to be extended with domain separation)
- [ ] Transactions
- [ ] Merkle trees
- [ ] Genesis block
- [ ] Chain validation

## Part 2 — Cryptography and Identity
Establishing ownership, identity and transaction authenticity.
- [ ] Public/private key cryptography
- [ ] Digital signatures
- [ ] Address generation
- [ ] Transaction signing
- [ ] Signature verification
- [ ] Key management

## Part 3 — Transaction and State Engine
Managing transaction processing and blockchain state.
- [ ] Transaction pool (mempool)
- [ ] UTXO or account-based state model
- [ ] Transaction validation
- [ ] Double-spending prevention
- [ ] State transitions
- [ ] Balance and ownership verification

## Part 4 — Consensus and Mining
Allowing independent nodes to agree on the blockchain's history.
- [ ] Proof of Work
- [ ] Difficulty adjustment
- [ ] Mining rewards
- [ ] Accumulated chainwork
- [ ] Fork choice
- [ ] Chain reorganizations

## Part 5 — Networking and P2P
Connecting independent nodes into a distributed network.
- [x] TCP fundamentals and framing (`sacrypt/network/framing.py`, `tests/test_framing.py`)
- [x] Application-level protocol (`sacrypt/network/protocol.py`, `tests/test_protocol.py`)
- [x] Peer connection lifecycle (`sacrypt/network/handshake.py`, `sacrypt/network/connection.py`)
- [x] Peer management (`sacrypt/network/peer_manager.py`, `docs/NETWORKING_SPEC.md`)
- [ ] Message handling and dispatch
- [ ] Node discovery
- [ ] Message propagation
- [ ] Blockchain synchronization
- [ ] Asynchronous networking and reliability

## Part 6 — Storage and Persistence
Making node data durable and recoverable.
- [ ] SQLite storage
- [ ] Block indexing
- [ ] Transaction indexing
- [ ] UTXO/state persistence
- [ ] Atomic updates
- [ ] Recovery after crashes

## Part 7 — Execution and Advanced Blockchain Features
Building the execution and validation environment.
- [ ] Script or transaction execution engine
- [ ] Validation rules
- [ ] Resource limits
- [ ] Optional smart-contract execution
- [ ] Execution isolation

## Part 8 — Node API and Developer Interface
Making the blockchain accessible to applications and developers.
- [ ] REST API
- [ ] Wallet API
- [ ] Block and transaction queries
- [ ] Node administration
- [ ] WebSocket event streaming

## Part 9 — Security Engineering
Testing the blockchain against adversarial behaviour.
- [ ] Threat modelling
- [ ] Attack simulation
- [ ] Invalid transaction attacks
- [ ] Eclipse and Sybil attack experiments
- [ ] Consensus manipulation experiments
- [ ] Fuzzing and property-based testing

## Part 10 — Deployment and Blockchain Explorer
Turning the system into a reproducible, multi-node demonstration.
- [ ] Dockerized nodes
- [ ] Multi-node network
- [ ] Independent databases
- [ ] React blockchain explorer
- [ ] Monitoring and logging
- [ ] Reproducible experiments
