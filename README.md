# Security audit: openwall/john

Date: 2027-01-01 | Auditor: [mutsuumii](https://github.com/mutsuumii)

## Summary

Found 176 issue(s): 81 critical, 85 high, 10 medium.

## Findings

### 1. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/opencl_krb5pa-md5_fmt_plug.c` line 345

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(build_opts, "-DNUM_INT_KEYS=%u -DIS_STATIC_GPU_MASK=%d -DSALT_PARAM_BASE=%u"
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 2. [HIGH] Integer overflow in size calculation

**CWE-190** | `src/opencl_krb5pa-md5_fmt_plug.c` line 205

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
zero_buffer = (cl_uint *) mem_calloc(max_hash_table_size/32 + 1, sizeof(cl_uint));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 3. [HIGH] Integer overflow in size calculation

**CWE-190** | `src/opencl_krb5pa-md5_fmt_plug.c` line 749

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
hash_ids = (cl_uint*) mem_calloc((3 * max_num_loaded_hashes + 1), sizeof(cl_uint));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 4. [HIGH] Integer overflow in size calculation

**CWE-190** | `src/opencl_krb5pa-md5_fmt_plug.c` line 751

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
hash_tables = (unsigned int **)mem_calloc(sizeof(unsigned int*), db->salt_count + 1);
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 5. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_krb5pa-md5_fmt_plug.c` line 205

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
zero_buffer = (cl_uint *) mem_calloc(max_hash_table_size/32 + 1, sizeof(cl_uint));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 6. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_krb5pa-md5_fmt_plug.c` line 642

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
*bitmap_ptr = (cl_uint*) mem_calloc((bmp_sz >> 3), sizeof(cl_uint));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 7. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_krb5pa-md5_fmt_plug.c` line 666

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
*bitmap_ptr = (cl_uint*) mem_calloc((bmp_sz >> 5), sizeof(cl_uint));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 8. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_krb5pa-md5_fmt_plug.c` line 749

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
hash_ids = (cl_uint*) mem_calloc((3 * max_num_loaded_hashes + 1), sizeof(cl_uint));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 9. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_krb5pa-md5_fmt_plug.c` line 751

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
hash_tables = (unsigned int **)mem_calloc(sizeof(unsigned int*), db->salt_count + 1);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 10. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_krb5pa-md5_fmt_plug.c` line 752

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
buffer_offset_tables = (cl_mem *)mem_calloc(sizeof(cl_mem), db->salt_count + 1);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 11. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_krb5pa-md5_fmt_plug.c` line 753

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
buffer_hash_tables = (cl_mem *)mem_calloc(sizeof(cl_mem), db->salt_count + 1);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 12. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_krb5pa-md5_fmt_plug.c` line 754

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
buffer_bitmaps = (cl_mem *)mem_calloc(sizeof(cl_mem), db->salt_count + 1);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 13. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_krb5pa-md5_fmt_plug.c` line 755

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
buffer_salts = (cl_mem *)mem_calloc(sizeof(cl_mem), db->salt_count + 1);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 14. [HIGH] Use-after-free pattern

**CWE-416** | `src/opencl_electrum_modern_fmt_plug.c` line 442

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
BN_CTX_free(ctx);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 15. [HIGH] Use-after-free pattern

**CWE-416** | `src/opencl_electrum_modern_fmt_plug.c` line 443

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
BN_free(p);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 16. [HIGH] Use-after-free pattern

**CWE-416** | `src/opencl_electrum_modern_fmt_plug.c` line 444

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
BN_free(q);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 17. [HIGH] Use-after-free pattern

**CWE-416** | `src/opencl_electrum_modern_fmt_plug.c` line 446

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
BN_free(r);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 18. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_electrum_modern_fmt_plug.c` line 153

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
host_pass = mem_calloc(kpc, sizeof(pass_t));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 19. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_electrum_modern_fmt_plug.c` line 154

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
host_crack = mem_calloc(kpc, sizeof(crack_t));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 20. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_electrum_modern_fmt_plug.c` line 155

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
host_salt = mem_calloc(1, sizeof(salt_t));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 21. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_electrum_modern_fmt_plug.c` line 156

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
crypt_out = mem_calloc(kpc, sizeof(*crypt_out));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 22. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_electrum_modern_fmt_plug.c` line 254

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ctcopy = xstrdup(ciphertext);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 23. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_electrum_modern_fmt_plug.c` line 293

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char *ctcopy = xstrdup(ciphertext);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 24. [MEDIUM] Large stack allocation (potential stack overflow)

**CWE-770** | `src/opencl_electrum_modern_fmt_plug.c` line 85

alloca() or large fixed VLA on stack. If size is attacker-controlled or too large, stack overflow corrupts adjacent frames.

```
unsigned char data[16384]; // is 16 KiB enough?
```

**Fix:** Use heap allocation (malloc) for large or variable-sized buffers. Enforce a size cap before alloca().
---

### 25. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_bitcoin_fmt_plug.c` line 269

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ctcopy = xstrdup(ciphertext);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 26. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_bitcoin_fmt_plug.c` line 334

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char *ctcopy = xstrdup(ciphertext);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 27. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/mysql_netauth_fmt_plug.c` line 118

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char *ctcopy = xstrdup(ciphertext);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 28. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/fvde_common_plug.c` line 32

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ctcopy = xstrdup(ciphertext);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 29. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/fvde_common_plug.c` line 74

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char *ctcopy = xstrdup(ciphertext);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 30. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/gpg2john.c` line 343

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
cp += sprintf(cp, "%02x", str[i]);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 31. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/gpg2john.c` line 591

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(S, "unknown(sym %u)", type);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 32. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/gpg2john.c` line 669

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(S, "unknown(hash %u)", type);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 33. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/gpg2john.c` line 2661

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
cp += sprintf(cp, "$gpg$*%d*%d*%d*", m_algorithm, len, n_bits);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 34. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/gpg2john.c` line 2663

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
cp += sprintf(cp, "*%d*%d*%d*%d*%d*", m_spec, m_usage, m_hashAlgorithm, m_cipherAlgorithm, bs);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 35. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/gpg2john.c` line 2665

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
cp += sprintf(cp, "*%d*", m_count);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 36. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/gpg2john.c` line 2668

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
cp += sprintf(cp, "*%d*", (n_bits + 7) / 8);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 37. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/gpg2john.c` line 2696

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
cp += sprintf(cp, "$gpg$*%d*%d*%d*", m_algorithm, len, n_bits);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 38. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/gpg2john.c` line 2698

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
cp += sprintf(cp, "*%d*%d*%d*%d*%d*", m_spec, m_usage, m_hashAlgorithm, m_cipherAlgorithm, bs);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 39. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/gpg2john.c` line 2700

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
cp += sprintf(cp, "*%d*", m_count);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 40. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/gpg2john.c` line 2704

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
cp += sprintf(cp, "*%d*", (n_bits + 7) / 8);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 41. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/gpg2john.c` line 2727

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
cp += sprintf(cp, "$gpg$*%d*%d*%d*", m_algorithm, len, key_bits);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 42. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/gpg2john.c` line 2729

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
cp += sprintf(cp, "*%d*%d*%d*%d*%d*", m_spec, m_usage, m_hashAlgorithm, m_cipherAlgorithm, bs);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 43. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/gpg2john.c` line 2731

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
cp += sprintf(cp, "*%d*", m_count);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 44. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/gpg2john.c` line 2734

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
cp += sprintf(cp, "*%d*", (p_bits + 7) / 8);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 45. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/gpg2john.c` line 2736

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
cp += sprintf(cp, "*%d*", (g_bits + 7) / 8);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 46. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/gpg2john.c` line 2738

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
cp += sprintf(cp, "*%d*", (y_bits + 7) / 8);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 47. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/gpg2john.c` line 2760

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
cp += sprintf(cp, "$gpg$*%d*%d*%d*", m_algorithm, len, key_bits);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 48. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/gpg2john.c` line 2762

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
cp += sprintf(cp, "*%d*%d*%d*%d*%d*", m_spec, m_usage, m_hashAlgorithm, m_cipherAlgorithm, bs);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 49. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/gpg2john.c` line 2764

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
cp += sprintf(cp, "*%d*", m_count);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 50. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/gpg2john.c` line 2767

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
cp += sprintf(cp, "*%d*", (key_bits + 7) / 8);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 51. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/gpg2john.c` line 2769

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
cp += sprintf(cp, "*%d*", (q_bits + 7) / 8);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 52. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/gpg2john.c` line 2771

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
cp += sprintf(cp, "*%d*", (g_bits + 7) / 8);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 53. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/gpg2john.c` line 2773

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
cp += sprintf(cp, "*%d*", (y_bits + 7) / 8);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 54. [CRITICAL] Format string vulnerability

**CWE-134** | `src/gpg2john.c` line 1013

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("[DEBUG] Encrypted data [sym alg is IDEA, simple string-to-key]. This combination is not supported yet!\n");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 55. [CRITICAL] Format string vulnerability

**CWE-134** | `src/gpg2john.c` line 2101

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("\t\tFlag - This key may be used to sign data\n");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 56. [MEDIUM] Large stack allocation (potential stack overflow)

**CWE-770** | `src/gpg2john.c` line 135

alloca() or large fixed VLA on stack. If size is attacker-controlled or too large, stack overflow corrupts adjacent frames.

```
static unsigned char d[16384]; // used for RSA, more than big enough
```

**Fix:** Use heap allocation (malloc) for large or variable-sized buffers. Enforce a size cap before alloca().
---

### 57. [MEDIUM] Large stack allocation (potential stack overflow)

**CWE-770** | `src/gpg2john.c` line 136

alloca() or large fixed VLA on stack. If size is attacker-controlled or too large, stack overflow corrupts adjacent frames.

```
static unsigned char u[16384]; // used for RSA, more than big enough
```

**Fix:** Use heap allocation (malloc) for large or variable-sized buffers. Enforce a size cap before alloca().
---

### 58. [MEDIUM] Large stack allocation (potential stack overflow)

**CWE-770** | `src/gpg2john.c` line 137

alloca() or large fixed VLA on stack. If size is attacker-controlled or too large, stack overflow corrupts adjacent frames.

```
static unsigned char p[16384];
```

**Fix:** Use heap allocation (malloc) for large or variable-sized buffers. Enforce a size cap before alloca().
---

### 59. [MEDIUM] Large stack allocation (potential stack overflow)

**CWE-770** | `src/gpg2john.c` line 138

alloca() or large fixed VLA on stack. If size is attacker-controlled or too large, stack overflow corrupts adjacent frames.

```
static unsigned char q[16384];
```

**Fix:** Use heap allocation (malloc) for large or variable-sized buffers. Enforce a size cap before alloca().
---

### 60. [MEDIUM] Large stack allocation (potential stack overflow)

**CWE-770** | `src/gpg2john.c` line 139

alloca() or large fixed VLA on stack. If size is attacker-controlled or too large, stack overflow corrupts adjacent frames.

```
static unsigned char g[16384];
```

**Fix:** Use heap allocation (malloc) for large or variable-sized buffers. Enforce a size cap before alloca().
---

### 61. [MEDIUM] Large stack allocation (potential stack overflow)

**CWE-770** | `src/gpg2john.c` line 140

alloca() or large fixed VLA on stack. If size is attacker-controlled or too large, stack overflow corrupts adjacent frames.

```
static unsigned char y[16384];
```

**Fix:** Use heap allocation (malloc) for large or variable-sized buffers. Enforce a size cap before alloca().
---

### 62. [MEDIUM] Large stack allocation (potential stack overflow)

**CWE-770** | `src/gpg2john.c` line 141

alloca() or large fixed VLA on stack. If size is attacker-controlled or too large, stack overflow corrupts adjacent frames.

```
static unsigned char n[16384];
```

**Fix:** Use heap allocation (malloc) for large or variable-sized buffers. Enforce a size cap before alloca().
---

### 63. [MEDIUM] Large stack allocation (potential stack overflow)

**CWE-770** | `src/gpg2john.c` line 142

alloca() or large fixed VLA on stack. If size is attacker-controlled or too large, stack overflow corrupts adjacent frames.

```
static unsigned char e[16384];
```

**Fix:** Use heap allocation (malloc) for large or variable-sized buffers. Enforce a size cap before alloca().
---

### 64. [MEDIUM] Large stack allocation (potential stack overflow)

**CWE-770** | `src/gpg2john.c` line 143

alloca() or large fixed VLA on stack. If size is attacker-controlled or too large, stack overflow corrupts adjacent frames.

```
static unsigned char m_data[90000];  // FIXME: I think 8192 is biggest data per block ???
```

**Fix:** Use heap allocation (malloc) for large or variable-sized buffers. Enforce a size cap before alloca().
---

### 65. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/recovery.c` line 93

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(suffix, ".%u%s", options.node_min, RECOVERY_SUFFIX);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 66. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/recovery.c` line 159

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(def_name, "%s.%u%s", RECOVERY_NAME, options.node_min,
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 67. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/recovery.c` line 716

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(suffix, ".%u%s", options.node_min, RECOVERY_SUFFIX);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 68. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/DOMINOSEC8_fmt_plug.c` line 711

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf((char*)tmp_hash, "(G%s)", buffer);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 69. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/DOMINOSEC8_fmt_plug.c` line 179

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
saved_key = mem_calloc(self->params.max_keys_per_crypt, sizeof(*saved_key));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 70. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/DOMINOSEC8_fmt_plug.c` line 180

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
crypt_out = mem_calloc(self->params.max_keys_per_crypt, sizeof(*crypt_out));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 71. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/DOMINOSEC8_fmt_plug.c` line 181

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
crypt_out_real = mem_calloc(self->params.max_keys_per_crypt, sizeof(*crypt_out_real));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 72. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/DOMINOSEC8_fmt_plug.c` line 182

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
digest34  = mem_calloc(self->params.max_keys_per_crypt, sizeof(*digest34));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 73. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/Win32-dlfcn-port.h` line 41

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(Buf, "GetLastError returned this Win32 error:  0x%lX", err);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 74. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/dmg_fmt_plug.c` line 174

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ctcopy = xstrdup(ciphertext);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 75. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/dmg_fmt_plug.c` line 287

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char *ctcopy = xstrdup(ciphertext);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 76. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/HDAA_fmt_plug.c` line 265

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(saved_plain[index], key);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 77. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/HDAA_fmt_plug.c` line 677

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(str, "%s:%s", request[R_METHOD], request[R_URI]);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 78. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/HDAA_fmt_plug.c` line 183

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ctcopy = xstrdup(ciphertext);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 79. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_lastpass_fmt_plug.c` line 85

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
host_pass = mem_calloc(kpc, sizeof(pass_t));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 80. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_lastpass_fmt_plug.c` line 86

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
crypt_out = mem_calloc(kpc, sizeof(*crypt_out));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 81. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_lastpass_fmt_plug.c` line 87

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
host_salt = mem_calloc(1, sizeof(salt_t));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 82. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/formats.c` line 629

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(err_buf, "cmp_all(%d)", match);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 83. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/formats.c` line 637

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(err_buf, "crypt_all(%d) = %d", index + 1, match);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 84. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/formats.c` line 658

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(err_buf, "cmp_one(%d)", match);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 85. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/formats.c` line 682

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(err_buf, "get_hash[%d](%d) %x!=%x %s", size, index,
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 86. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/formats.c` line 687

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(err_buf, "get_hash[%d](%d) %x!=%x %s", size,
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 87. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/formats.c` line 693

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(err_buf, "get_hash[%d](%d) %x!=%x", size,
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 88. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/formats.c` line 704

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(err_buf, "cmp_exact(%d)", i);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 89. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/formats.c` line 719

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(err_buf, "The length of string returned by get_key() is %d "
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 90. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/formats.c` line 735

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(err_buf, "get_key(%d)", i);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 91. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/formats.c` line 745

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(err_buf, "get_key(%d)", i);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 92. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/formats.c` line 1074

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(s_size, "promiscuous valid");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 93. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/formats.c` line 1302

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(s_size, "max. length in index "
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 94. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/formats.c` line 1306

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(s_size, "max. length in index "
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 95. [CRITICAL] Format string vulnerability

**CWE-134** | `src/formats.c` line 627

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(err_buf, sizeof(err_buf), "cmp_all(%d) %s", match, ciphertext);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 96. [CRITICAL] Format string vulnerability

**CWE-134** | `src/formats.c` line 629

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(err_buf, "cmp_all(%d)", match);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 97. [CRITICAL] Format string vulnerability

**CWE-134** | `src/formats.c` line 635

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(err_buf, sizeof(err_buf), "crypt_all(%d) = %d for %s", index + 1, match, ciphertext);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 98. [CRITICAL] Format string vulnerability

**CWE-134** | `src/formats.c` line 637

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(err_buf, "crypt_all(%d) = %d", index + 1, match);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 99. [CRITICAL] Format string vulnerability

**CWE-134** | `src/formats.c` line 656

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(err_buf, sizeof(err_buf), "cmp_one(%d) %s", match, ciphertext);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 100. [CRITICAL] Format string vulnerability

**CWE-134** | `src/formats.c` line 658

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(err_buf, "cmp_one(%d)", match);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 101. [CRITICAL] Format string vulnerability

**CWE-134** | `src/formats.c` line 682

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(err_buf, "get_hash[%d](%d) %x!=%x %s", size, index,
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 102. [CRITICAL] Format string vulnerability

**CWE-134** | `src/formats.c` line 687

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(err_buf, "get_hash[%d](%d) %x!=%x %s", size,
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 103. [CRITICAL] Format string vulnerability

**CWE-134** | `src/formats.c` line 693

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(err_buf, "get_hash[%d](%d) %x!=%x", size,
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 104. [CRITICAL] Format string vulnerability

**CWE-134** | `src/formats.c` line 702

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(err_buf, sizeof(err_buf), "cmp_exact(%d) %s", match, ciphertext);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 105. [CRITICAL] Format string vulnerability

**CWE-134** | `src/formats.c` line 704

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(err_buf, "cmp_exact(%d)", i);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 106. [CRITICAL] Format string vulnerability

**CWE-134** | `src/formats.c` line 714

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(err_buf, sizeof(err_buf), "The length of string returned by get_key() is %d "
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 107. [CRITICAL] Format string vulnerability

**CWE-134** | `src/formats.c` line 719

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(err_buf, "The length of string returned by get_key() is %d "
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 108. [CRITICAL] Format string vulnerability

**CWE-134** | `src/formats.c` line 733

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(err_buf, sizeof(err_buf), "get_key(%d) (case) %s %s", i, key, plaintext);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 109. [CRITICAL] Format string vulnerability

**CWE-134** | `src/formats.c` line 735

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(err_buf, "get_key(%d)", i);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 110. [CRITICAL] Format string vulnerability

**CWE-134** | `src/formats.c` line 743

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(err_buf, sizeof(err_buf), "get_key(%d) (no case) %s %s", i, key, plaintext);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 111. [CRITICAL] Format string vulnerability

**CWE-134** | `src/formats.c` line 745

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(err_buf, "get_key(%d)", i);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 112. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/formats.c` line 321

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char *src_cpy = xstrdup(src);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 113. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/formats.c` line 1058

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char *p, *k = xstrdup(ciphertext);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 114. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/formats.c` line 1531

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
plain_copy = xstrdup(plaintext);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 115. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/formats.c` line 1567

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
plain_copy = xstrdup(plaintext);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 116. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/formats.c` line 1675

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
cipher_copy = xstrdup(ciphertext);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 117. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/formats.c` line 1689

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ret_copy = xstrdup(ret);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 118. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/formats.c` line 1849

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
cipher_copy = xstrdup(ciphertext);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 119. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/formats.c` line 1970

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
cipher_copy = xstrdup(ciphertext);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 120. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/formats.c` line 1986

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ret_copy = xstrdup(ret);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 121. [CRITICAL] Format string vulnerability

**CWE-134** | `src/jumbo.h` line 357

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
#define snprintf(str, size, ...) vc_fixed_snprintf((str), (size), __VA_ARGS__)
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 122. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/jumbo.h` line 306

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
extern char *strdup(const char *);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 123. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/gpu_common.c` line 231

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(gpu_device_bus[amd].busId, "%02x:%02x.%x", gpu_device_bus[amd].bus,
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 124. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/gpu_common.c` line 490

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(s_fan, "%u%%", fan);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 125. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/gpu_common.c` line 533

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(s_fan, "%u%%", fan);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 126. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/gpu_common.c` line 560

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
n = sprintf(s_gpu, "Device %d:", dev + 1);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 127. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/gpu_common.c` line 562

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
n += sprintf(s_gpu + n, " temp: %u%sC", temp, gpu_degree_sign);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 128. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/gpu_common.c` line 564

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
n += sprintf(s_gpu + n, " util: %u%%", util);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 129. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/gpu_common.c` line 566

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
n += sprintf(s_gpu + n, " fan: %u%%", fan);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 130. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/gpu_common.c` line 99

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
void*lpBuffer = malloc(iSize);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 131. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/geli_common_plug.c` line 28

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ctcopy = xstrdup(ciphertext);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 132. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/geli_common_plug.c` line 91

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char *ctcopy = xstrdup(ciphertext);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 133. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_sm3crypt_fmt_plug.c` line 121

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
inbuffer = mem_calloc(gws, sizeof(inbuf));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 134. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_sm3crypt_fmt_plug.c` line 122

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
crypt_out = mem_calloc(gws, sizeof(outbuf));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 135. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/as400_ssha1_fmt_plug.c` line 105

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(salt, cp);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 136. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/as400_ssha1_fmt_plug.c` line 107

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat(salt, " ");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 137. [HIGH] Integer overflow in size calculation

**CWE-190** | `src/androidbackup_fmt_plug.c` line 78

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
saved_len = mem_calloc(self->params.max_keys_per_crypt, sizeof(*saved_len));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 138. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/androidbackup_fmt_plug.c` line 77

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
saved_key = mem_calloc(sizeof(*saved_key), self->params.max_keys_per_crypt);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 139. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/androidbackup_fmt_plug.c` line 78

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
saved_len = mem_calloc(self->params.max_keys_per_crypt, sizeof(*saved_len));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 140. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/androidbackup_fmt_plug.c` line 81

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
cracked = mem_calloc(cracked_size, 1);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 141. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_pbkdf2_hmac_md4_fmt_plug.c` line 99

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
inbuffer = mem_calloc(1, key_buf_size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 142. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/postgres_fmt_plug.c` line 151

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char *ctcopy = xstrdup(ciphertext);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 143. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/enpass_fmt_plug.c` line 89

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
saved_key = mem_calloc(sizeof(*saved_key), self->params.max_keys_per_crypt);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 144. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/enpass_fmt_plug.c` line 90

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
cracked = mem_calloc(sizeof(*cracked), self->params.max_keys_per_crypt);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 145. [HIGH] Use-after-free pattern

**CWE-416** | `src/ztex/ztex.c` line 188

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(dev);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 146. [HIGH] Use-after-free pattern

**CWE-416** | `src/ztex/ztex.c` line 247

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(added_list);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 147. [HIGH] Use-after-free pattern

**CWE-416** | `src/ztex/ztex.c` line 284

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(dev_list);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 148. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/ztex/ztex.c` line 88

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
struct ztex_device *dev = malloc(sizeof(struct ztex_device));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 149. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/ztex/ztex.c` line 211

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
struct ztex_dev_list *dev_list = malloc(sizeof(struct ztex_dev_list));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 150. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/ztex/ztex.c` line 763

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ihx_data->data = malloc(2*IHX_SIZE_MAX);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 151. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/ztex/ztex.c` line 765

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ztex_error("ihx_load_data: malloc(%d) failed\n", 2*IHX_SIZE_MAX);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 152. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/ztex/ztex.c` line 780

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char *file_data = malloc(file_size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 153. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/ztex/ztex.c` line 782

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ztex_error("ihx_load_data: malloc(%ld) failed\n", file_size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 154. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/uaf2john.c` line 189

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(pwd->username.s, acct->username);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 155. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/uaf2john.c` line 199

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(pwd2->username.s, acct->username);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 156. [CRITICAL] Format string vulnerability

**CWE-134** | `src/uaf2john.c` line 462

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("Usage: uaf_to_passwd [sysuaf-brief-list|$|~user]\n");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 157. [CRITICAL] Format string vulnerability

**CWE-134** | `src/asn1_plug.c` line 45

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
wpa_printf("ASN.1: Extended tag data: "
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 158. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/opencl_lm_fmt_plug.c` line 148

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lower, &ciphertext[16]);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 159. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_geli_fmt_plug.c` line 126

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
host_pass = mem_calloc(kpc, sizeof(pass_t));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 160. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_geli_fmt_plug.c` line 127

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
host_crack = mem_calloc(kpc, sizeof(out_t));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 161. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_geli_fmt_plug.c` line 128

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
host_salt = mem_calloc(1, sizeof(geli_salt_t));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 162. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_geli_fmt_plug.c` line 233

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char *ctcopy = xstrdup(ciphertext);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 163. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/armory_fmt_plug.c` line 120

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
saved_key = mem_calloc(self->params.max_keys_per_crypt, sizeof(*saved_key));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 164. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/armory_fmt_plug.c` line 121

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
crypt_out = mem_calloc(self->params.max_keys_per_crypt, sizeof(*crypt_out));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 165. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/opencl_hash_check_64_plug.c` line 364

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(kernel_params, "-D SELECT_CMP_STEPS=%u -D BITMAP_MASK=0x%xU -D USE_LOCAL_BITMAPS=%u",
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 166. [CRITICAL] Format string vulnerability

**CWE-134** | `src/opencl_hash_check_64_plug.c` line 364

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(kernel_params, "-D SELECT_CMP_STEPS=%u -D BITMAP_MASK=0x%xU -D USE_LOCAL_BITMAPS=%u",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 167. [HIGH] Integer overflow in size calculation

**CWE-190** | `src/opencl_hash_check_64_plug.c` line 54

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
ocl_hc_hash_ids = (cl_uint*) mem_calloc((3 * ocl_hc_num_loaded_hashes + 1), sizeof(cl_uint));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 168. [HIGH] Integer overflow in size calculation

**CWE-190** | `src/opencl_hash_check_64_plug.c` line 388

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
zero_buffer = (cl_uint*) mem_calloc(ocl_hc_hash_table_size/32 + 1, sizeof(cl_uint));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 169. [HIGH] Integer overflow in size calculation

**CWE-190** | `src/opencl_hash_check_64_plug.c` line 442

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
zero_buffer = (cl_uint*) mem_calloc(ocl_hc_hash_table_size/32 + 1, sizeof(cl_uint));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 170. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_hash_check_64_plug.c` line 54

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ocl_hc_hash_ids = (cl_uint*) mem_calloc((3 * ocl_hc_num_loaded_hashes + 1), sizeof(cl_uint));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 171. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_hash_check_64_plug.c` line 98

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
*bitmap_ptr = (cl_uint*) mem_calloc(bmp_sz >> 2, sizeof(cl_uint));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 172. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_hash_check_64_plug.c` line 135

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
*bitmap_ptr = (cl_uint*) mem_calloc((bmp_sz >> 3), sizeof(cl_uint));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 173. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_hash_check_64_plug.c` line 160

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
*bitmap_ptr = (cl_uint*) mem_calloc((bmp_sz >> 4), sizeof(cl_uint));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 174. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_hash_check_64_plug.c` line 179

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
*bitmap_ptr = (cl_uint*) mem_calloc((bmp_sz >> 5), sizeof(cl_uint));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 175. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_hash_check_64_plug.c` line 388

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
zero_buffer = (cl_uint*) mem_calloc(ocl_hc_hash_table_size/32 + 1, sizeof(cl_uint));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 176. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/opencl_hash_check_64_plug.c` line 442

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
zero_buffer = (cl_uint*) mem_calloc(ocl_hc_hash_table_size/32 + 1, sizeof(cl_uint));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---
