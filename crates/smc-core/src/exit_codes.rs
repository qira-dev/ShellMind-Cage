/// Standardized process exit codes defined in BLUEPRINT.md Section 6.
pub const EXIT_OK: i32 = 0;
pub const EXIT_RUNTIME_ERR: i32 = 1;
pub const EXIT_POLICY_ERR: i32 = 2;
pub const EXIT_SANDBOX_VIOLATION: i32 = 10;
pub const EXIT_CANARY_TRIPPED: i32 = 11;
pub const EXIT_GOVERNOR_TRIPPED: i32 = 12;
pub const EXIT_KILL_SWITCH: i32 = 13;
