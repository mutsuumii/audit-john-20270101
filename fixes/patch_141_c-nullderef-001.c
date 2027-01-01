# Missing NULL check after allocation
# CWE-476 | Severity: HIGH
# File: src/opencl_pbkdf2_hmac_md4_fmt_plug.c line 99

**Risk:** Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
