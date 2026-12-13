//! Hardware-in-the-Loop (HIL) async provider interface and fault-injecting simulator.

pub mod simulator;
pub mod traits;

pub use simulator::{
    DEFAULT_OVERCURRENT_LIMIT_MA, FaultInjection, SimulatedHilProvider, SimulatorConfig,
};
pub use traits::{
    HilError, HilFaultKind, HilProvider, HilResult, HilStatus, PdProfile, PowerSample, UsbRoute,
};
