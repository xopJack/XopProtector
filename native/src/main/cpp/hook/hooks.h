#pragma once

namespace protector::hook {

/** Idempotent bytehook_init — safe from constructor and init_app. */
void ensure_bytehook();

/** ART DefineClass/LoadClass + mmap/execve hooks. */
void install_hooks();

/**
 * ARM/ARM64 shell running under Houdini / NDK translation (x86_64 emulator).
 * False on real devices and on native x86/x86_64 shells.
 */
bool is_native_bridge_runtime();

} // namespace protector::hook
