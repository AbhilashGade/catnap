//! catnap's control plane.
//!
//! Desired state (services, relationship tuples, routes) lives in a log
//! replicated with Paxos across the control nodes named in the cluster
//! settings ([`replica`]). Every write is authorized with relationship-based
//! access control ([`rebac`]) when it's applied ([`state`]), and clients
//! reach it over mutual TLS with certificates from the cluster CA.

pub mod api;
pub mod pki;
pub mod rebac;
pub mod replica;
pub mod sched;
pub mod state;
pub mod storage;
