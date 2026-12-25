# compat_130: a frozen SDK 1.3.0 extension

This project is written only with SDK 1.3.0 features and is **frozen**. It proves that an extension built for 1.3.0
keeps working, unchanged, on every later 1.x version. Never edit it to make a test pass: a difference between a run
and `expected/` means the SDK broke a 1.3.0 promise.

`expected/` was written by SDK 1.3.0 itself (commit `85f8cd4`), with `python -m tests.compat_130_record`.
