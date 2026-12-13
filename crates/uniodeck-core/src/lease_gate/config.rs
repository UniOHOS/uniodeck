//! Deployment boundary selected only by the trusted composition root.
//! Do not deserialize this from a client, device claim or registry snapshot.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum LeaseMode {
    #[default]
    Managed,
    /// No physical resources, discovery backend or live adapters.
    IsolatedSimulation,
}
