//! Wave 4 Mesh Control Plane: Tailscale `status --json` discovery, WireGuard IP binding guards,
//! HMAC-SHA256 + Ed25519 request signing with anti-replay cache, cross-node `DelegateScheduler`,
//! and atomic `< 50 MiB` secret-free `Move Thread`.

pub mod auth;
pub mod client;
pub mod discovery;
pub mod error;
pub mod migration;
pub mod protocol;
pub mod scheduler;
pub mod server;

pub use auth::{
    canonical_signing_payload, generate_cluster_secret, sign_mesh_request, verify_signed_request,
    NodeIdentityKey, NonceReplayCache, SignedMeshHeaders, DEFAULT_MAX_SKEW_SECS, HEADER_NODE,
    HEADER_NODE_PUBKEY, HEADER_NODE_SIG, HEADER_NONCE, HEADER_SIGNATURE, HEADER_TIMESTAMP,
};
pub use client::MeshClient;
pub use discovery::{
    discover_tailscale_topology, is_tailscale_ip, local_tailscale_bind_addr,
    merge_discovered_nodes, parse_tailscale_status_json, validate_mesh_bind_addr,
    TailscalePeerInfo, TailscaleTopology,
};
pub use error::MeshError;
pub use migration::{MoveThreadCoordinator, MoveThreadOutcome, MoveThreadParams};
pub use protocol::{
    DelegateTaskRequest, DelegateTaskResponse, MeshPingResponse, MoveAbortRequest,
    MoveAbortResponse, MoveCommitResponse, MovePrepareRequest, MovePrepareResponse,
    ThreadMigrationSnapshot,
};
pub use scheduler::{build_node_candidates, DelegateScheduler, NodeCandidate, ScheduledNode};
pub use server::{
    build_mesh_router, format_mesh_base_url, normalize_mesh_base_url, serve_mesh,
    spawn_mesh_server, MeshServerConfig, MeshState, StagedMigration, HEADER_MIGRATION_ID,
    HEADER_PATCH_SHA256,
};
