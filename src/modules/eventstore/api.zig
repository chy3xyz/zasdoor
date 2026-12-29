//! Event Store has no HTTP surface; it is an internal domain kernel consumed
//! by other modules' services (e.g. user event emission) and background jobs.

/// No routes are registered for the event-store kernel. Kept so the module
/// satisfies the standard five-file modulith layout.
pub fn registerRoutes(_: anytype) !void {}
