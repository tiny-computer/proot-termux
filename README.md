proot
=====
[![Travis build status](https://travis-ci.org/termux/proot.svg?branch=master)](https://travis-ci.org/termux/proot)

This is a copy of [the PRoot project](https://github.com/proot-me/PRoot/) with patches applied to work better under [Termux](https://termux.com).

Tiny Container fork
-------------------

The `master` branch tracks Termux PRoot and carries a small set of Tiny
Container patches:

* `--assured-path=<path>`: cache lstat(2) results of host paths during
  path canonicalisation.
* `--tiny-storage`: listen on `$PROOT_TMP_DIR/.tiny.storage` for
  dynamic external-storage bind/unbind requests from the Android app.
* `--wine`, `--x86`, `--x64`: binfmt_misc-like interpreter handling.
* Hidden-file naming kept compatible with existing Tiny containers
  (`.proot.` prefix for l2s and fake_id0 metadata files).
* `sysvipc` helper re-executed through `proot` in `PATH`.

### Building for Android arm64

Only the Android NDK and a libtalloc shared library are required; the
Termux package toolchain is not used.

```sh
TALLOC_LIB=/path/to/libtalloc.so scripts/build-android.sh --out out
```

`talloc.h` (talloc 2.4.4) is downloaded into `.build-cache/` on first
use.  Outputs are `out/proot`, `out/loader` (arm64) and `out/loader32`
(32-bit ARM).  The `loader32` binary is needed for 32-bit guest
programs on arm64.

The `classic74` branch is kept as the legacy PRoot variant for Tiny
Container, with only the loader ABI/address changes needed to share the
same loader binaries.
