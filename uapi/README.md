`drm.h` and `xe_drm.h` are Linux 7.0's `include/uapi/drm/`. `drm_mode.h` is empty on purpose: `drm.h`
includes it, and nothing here uses screen control. `gen.c` prints command numbers, sizes and offsets,
which `scripts/check-abi` compares with the ones the Go tests use.
