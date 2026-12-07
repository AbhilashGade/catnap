//! Hand-written declarations for the part of the libkrun C API this project uses.
//!
//! Signatures match `libkrun.h` from libkrun 1.19.8 (`/opt/homebrew/include/libkrun.h`).
//! Every function returns zero (or a non-negative value) on success and a negative
//! errno on failure.

use std::ffi::c_char;

unsafe extern "C" {
    pub fn krun_set_log_level(level: u32) -> i32;
    pub fn krun_create_ctx() -> i32;
    pub fn krun_free_ctx(ctx_id: u32) -> i32;
    pub fn krun_set_vm_config(ctx_id: u32, num_vcpus: u8, ram_mib: u32) -> i32;
    pub fn krun_set_root(ctx_id: u32, root_path: *const c_char) -> i32;
    pub fn krun_set_port_map(ctx_id: u32, port_map: *const *const c_char) -> i32;
    pub fn krun_set_workdir(ctx_id: u32, workdir_path: *const c_char) -> i32;
    pub fn krun_set_exec(
        ctx_id: u32,
        exec_path: *const c_char,
        argv: *const *const c_char,
        envp: *const *const c_char,
    ) -> i32;
    pub fn krun_set_console_output(ctx_id: u32, c_filepath: *const c_char) -> i32;
    pub fn krun_get_shutdown_eventfd(ctx_id: u32) -> i32;
    pub fn krun_start_enter(ctx_id: u32) -> i32;
}
