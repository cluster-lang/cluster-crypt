// Pure-Cluster Cryptographic Helpers for cluster-crypt (ChaCha20-Poly1305, AES-GCM, HKDF, Ed25519, BLAKE3, SHA-256/SHA-3, Base64/Hex).

import std.strings
import std.strbuf
import std.sysutil
import std.crypto

extern fn fopen(path: ptr, mode: ptr) -> ptr
extern fn fdopen(fd: i32, mode: ptr) -> ptr
extern fn fread(buf: ptr, sz: int, cnt: int, fp: ptr) -> int
extern fn fwrite(buf: ptr, sz: int, cnt: int, fp: ptr) -> int
extern fn fclose(fp: ptr) -> int
extern fn chmod(path: ptr, mode: i32) -> i32
extern fn getenv(name: ptr) -> ptr
extern fn isatty(fd: i32) -> i32
extern fn tcgetattr(fd: i32, termios_p: ptr) -> i32
extern fn tcsetattr(fd: i32, optional_actions: i32, termios_p: ptr) -> i32
extern fn read(fd: i32, buf: ptr, count: int) -> int
extern fn write(fd: i32, buf: ptr, count: int) -> int
extern fn close(fd: i32) -> i32

fn cc_wipe_bytes(&b: vector[int]):
    mut i := 0
    n := list_size(b)
    while i < n:
        b[(i)] = 0
        i = i + 1

fn cc_wipe_ptr(p: ptr, n: int):
    if p != null and n > 0:
        mem_set(p, 0, n)

fn cc_read_bytes(path: string, &ok: int) -> vector[int]:
    fp := fopen(str_cstr(path), str_cstr("rb"))
    if fp == null:
        ok = 0
        return vector[int]()
    mut cap := 65536
    mut buf := mem_alloc(cap)
    mut total := 0
    while 1 == 1:
        if total + 16384 > cap:
            ncap := cap * 2
            nbuf := mem_realloc(buf, ncap)
            if nbuf == null:
                break
            buf = nbuf
            cap = ncap
        got := fread(ptr_add(buf, total), 1, 16384, fp)
        if got <= 0:
            break
        total = total + got
    fclose(fp)
    out := vector[int]()
    mut i := 0
    while i < total:
        list_push(out, ptr_read_u8(ptr_add(buf, i)) & 255)
        i = i + 1
    mem_free(buf)
    ok = 1
    return out

fn cc_write_bytes(path: string, &data: vector[int]) -> int:
    fp := fopen(str_cstr(path), str_cstr("wb"))
    if fp == null:
        return 0
    n := list_size(data)
    if n > 0:
        buf := mem_alloc(n + 4)
        mut i := 0
        while i < n:
            ptr_write_u8(ptr_add(buf, i), data[(i)] & 255)
            i = i + 1
        w := fwrite(buf, 1, n, fp)
        mem_free(buf)
        fclose(fp)
        return if w == n: 1 else: 0
    fclose(fp)
    return 1

fn cc_random_bytes(n: int) -> vector[int]:
    out := vector[int]()
    fp := fopen(str_cstr("/dev/urandom"), str_cstr("rb"))
    if fp != null:
        buf := mem_alloc(n + 4)
        got := fread(buf, 1, n, fp)
        fclose(fp)
        mut i := 0
        while i < got:
            list_push(out, ptr_read_u8(ptr_add(buf, i)) & 255)
            i = i + 1
        mem_free(buf)
    if list_size(out) < n:
        // Fail closed on missing OS CSPRNG
        return vector[int]()
    return out

fn cc_derive_key32_rounds(pass: string, &salt16: vector[int], rounds: int) -> vector[int]:
    salt_hex := bytes_to_hex(salt16)
    mut acc := sha256(salt_hex + ":" + pass)
    mut r := 0
    while r < rounds:
        acc = sha256(acc + ":" + salt_hex)
        r = r + 1
    ikm := str_to_bytes(acc)
    prk := hkdf_extract(salt16, ikm)
    info := str_to_bytes("cluster-crypt-v1")
    return hkdf_expand(prk, info, 32)

fn cc_derive_key32(pass: string, &salt16: vector[int]) -> vector[int]:
    return cc_derive_key32_rounds(pass, salt16, 10000)

fn cc_bytes_to_b64(&data: vector[int]) -> string:
    n := list_size(data)
    if n == 0:
        return ""
    buf := mem_alloc(n + 4)
    mut i := 0
    while i < n:
        ptr_write_u8(ptr_add(buf, i), data[(i)] & 255)
        i = i + 1
    out := base64_encode_ptr(buf, n)
    mem_free(buf)
    return out

fn cc_b64_to_bytes(b64: string, &ok: int) -> vector[int]:
    len_buf := mem_alloc(8)
    raw := base64_decode_ptr(str_trim(b64), len_buf)
    n := ptr_read(len_buf)
    mem_free(len_buf)
    if raw == null:
        ok = 0
        return vector[int]()
    out := vector[int]()
    mut i := 0
    while i < n:
        list_push(out, ptr_read_u8(ptr_add(raw, i)) & 255)
        i = i + 1
    mem_free(raw)
    ok = 1
    return out

fn cc_hash_bytes(&data: vector[int], algo: string) -> string:
    if algo == "blake3":
        d := blake3_bytes(data)
        return bytes_to_hex(d)
    if algo == "sha3" or algo == "sha3-256":
        d := sha3_256_bytes(data)
        return bytes_to_hex(d)
    if algo == "sha1":
        return sha1(bytes_to_str(data))
    d := sha256_bytes(data)
    return bytes_to_hex(d)

fn cc_encrypt_bytes_rounds(&pt: vector[int], pass: string, cipher: string, rounds: int) -> string:
    salt16 := cc_random_bytes(16)
    nonce12 := cc_random_bytes(12)
    if list_size(salt16) != 16 or list_size(nonce12) != 12:
        return ""
    key32 := cc_derive_key32_rounds(pass, salt16, rounds)
    aad := str_to_bytes("CLUSTER_CRYPT_v2")
    mut ct_tag := vector[int]()
    mut cname := "chacha20-poly1305"
    if cipher == "aes" or cipher == "aes128-gcm":
        key16 := vector[int]()
        mut ki := 0
        while ki < 16:
            list_push(key16, key32[(ki)])
            ki = ki + 1
        ct_tag = aes128_gcm_seal(key16, nonce12, aad, pt)
        cname = "aes128-gcm"
    else:
        ct_tag = chacha20_poly1305_seal(key32, nonce12, aad, pt)
    return "#CLUSTER_CRYPT v2 " + cname + " " + to_text(rounds) + " " + bytes_to_hex(salt16) + " " + bytes_to_hex(nonce12) + " " + cc_bytes_to_b64(ct_tag) + "\n"

fn cc_encrypt_bytes(&pt: vector[int], pass: string, cipher: string) -> string:
    return cc_encrypt_bytes_rounds(pt, pass, cipher, 10000)

fn cc_decrypt_text(enc_txt: string, pass: string, &ok: int, &err: string) -> vector[int]:
    t := str_trim(enc_txt)
    mut ver := 0
    mut pos := 0
    if str_starts_with(t, "#CLUSTER_CRYPT v2 ") == 1:
        ver = 2
        pos = 18
    elif str_starts_with(t, "#CLUSTER_CRYPT v1 ") == 1:
        ver = 1
        pos = 18
    else:
        ok = 0
        err = "Invalid #CLUSTER_CRYPT header"
        return vector[int]()

    n := len(t)
    parts := vector[string]()
    need_parts := if ver == 2: 5 else: 4
    mut k := 0
    while k < need_parts:
        while pos < n and byte_at(t, pos) == 32: pos = pos + 1
        s0 := pos
        while pos < n and byte_at(t, pos) != 32: pos = pos + 1
        tok := substring(t, s0, pos - s0)
        if tok == "":
            ok = 0
            err = "Malformed encrypted header"
            return vector[int]()
        list_push(parts, tok)
        k = k + 1

    cname := parts[(0)]
    if cname != "chacha20-poly1305" and cname != "aes128-gcm":
        ok = 0
        err = "Unsupported cipher in header: " + cname
        return vector[int]()
    rounds := if ver == 2: int(parts[(1)]) else: 256
    if rounds < 1 or rounds > 1000000:
        ok = 0
        err = "Invalid KDF round count"
        return vector[int]()
    salt_idx := if ver == 2: 2 else: 1
    nonce_idx := if ver == 2: 3 else: 2
    ct_idx := if ver == 2: 4 else: 3

    salt16 := hex_to_bytes(parts[(salt_idx)])
    nonce12 := hex_to_bytes(parts[(nonce_idx)])
    if list_size(salt16) != 16 or list_size(nonce12) != 12:
        ok = 0
        err = "Corrupted salt/nonce"
        return vector[int]()
    mut b_ok := 0
    ct_tag := cc_b64_to_bytes(parts[(ct_idx)], b_ok)
    if b_ok == 0 or list_size(ct_tag) < 16:
        ok = 0
        err = "Corrupted ciphertext payload"
        return vector[int]()
    key32 := cc_derive_key32_rounds(pass, salt16, rounds)
    aad := str_to_bytes(if ver == 2: "CLUSTER_CRYPT_v2" else: "CLUSTER_CRYPT_v1")
    mut auth_ok := 0
    mut pt := vector[int]()
    if cname == "aes128-gcm":
        key16 := vector[int]()
        mut ki := 0
        while ki < 16:
            list_push(key16, key32[(ki)])
            ki = ki + 1
        pt = aes128_gcm_open(key16, nonce12, aad, ct_tag, auth_ok)
    else:
        pt = chacha20_poly1305_open(key32, nonce12, aad, ct_tag, auth_ok)
    if auth_ok == 0:
        ok = 0
        err = "Authentication failed: wrong password or tampered file"
        return vector[int]()
    ok = 1
    return pt

// --- Asymmetric X25519 + ChaCha20-Poly1305 File Seal/Open (like age) ---
fn cc_x25519_seal_bytes(&pt: vector[int], recip_pub_hex: string, &ok: int) -> string:
    recip_pub := hex_to_bytes(str_trim(recip_pub_hex))
    eph_priv := cc_random_bytes(32)
    nonce12 := cc_random_bytes(12)
    if list_size(recip_pub) != 32 or list_size(eph_priv) != 32 or list_size(nonce12) != 12:
        ok = 0
        return ""
    eph_pub := x25519_base(eph_priv)
    shared := x25519_scalarmult(eph_priv, recip_pub)
    salt := str_to_bytes("CLUSTER_X25519_v1")
    prk := hkdf_extract(salt, shared)
    key32 := hkdf_expand(prk, eph_pub, 32)
    aad := str_to_bytes("CLUSTER_CRYPT_PK_v1")
    ct_tag := chacha20_poly1305_seal(key32, nonce12, aad, pt)
    ok = 1
    return "#CLUSTER_CRYPT_PK v1 " + bytes_to_hex(eph_pub) + " " + bytes_to_hex(nonce12) + " " + cc_bytes_to_b64(ct_tag) + "\n"

fn cc_x25519_open_text(enc_txt: string, priv_hex: string, &ok: int, &err: string) -> vector[int]:
    t := str_trim(enc_txt)
    if str_starts_with(t, "#CLUSTER_CRYPT_PK v1 ") == 0:
        ok = 0; err = "Invalid #CLUSTER_CRYPT_PK v1 header"; return vector[int]()
    mut pos := 21
    n := len(t)
    parts := vector[string]()
    mut k := 0
    while k < 3:
        while pos < n and byte_at(t, pos) == 32: pos = pos + 1
        s0 := pos
        while pos < n and byte_at(t, pos) != 32: pos = pos + 1
        tok := substring(t, s0, pos - s0)
        if tok == "":
            ok = 0; err = "Malformed sealed header"; return vector[int]()
        list_push(parts, tok)
        k = k + 1
    eph_pub := hex_to_bytes(parts[(0)])
    nonce12 := hex_to_bytes(parts[(1)])
    priv := hex_to_bytes(str_trim(priv_hex))
    if list_size(eph_pub) != 32 or list_size(nonce12) != 12 or list_size(priv) != 32:
        ok = 0; err = "Invalid X25519 key or nonce"; return vector[int]()
    mut b_ok := 0
    ct_tag := cc_b64_to_bytes(parts[(2)], b_ok)
    if b_ok == 0 or list_size(ct_tag) < 16:
        ok = 0; err = "Corrupted sealed payload"; return vector[int]()
    shared := x25519_scalarmult(priv, eph_pub)
    salt := str_to_bytes("CLUSTER_X25519_v1")
    prk := hkdf_extract(salt, shared)
    key32 := hkdf_expand(prk, eph_pub, 32)
    aad := str_to_bytes("CLUSTER_CRYPT_PK_v1")
    mut auth_ok := 0
    pt := chacha20_poly1305_open(key32, nonce12, aad, ct_tag, auth_ok)
    if auth_ok == 0:
        ok = 0; err = "Decryption failed: wrong X25519 key or tampered file"; return vector[int]()
    ok = 1
    return pt

fn cc_uuid_v4() -> string:
    b := cc_random_bytes(16)
    if list_size(b) != 16:
        return ""
    b[(6)] = (b[(6)] & 15) | 64
    b[(8)] = (b[(8)] & 63) | 128
    h := bytes_to_hex(b)
    return substring(h, 0, 8) + "-" + substring(h, 8, 4) + "-" + substring(h, 12, 4) + "-" + substring(h, 16, 4) + "-" + substring(h, 20, 12)

// --- RFC 8018 PBKDF2-HMAC-SHA256 & RFC 7914 scrypt (Memory-Hard KDF) ---
fn cc_pbkdf2_hmac_sha256(&pass_bytes: vector[int], &salt: vector[int], c: int, dk_len: int) -> vector[int]:
    out := vector[int]()
    mut block_idx := 1
    while list_size(out) < dk_len:
        sb := vector[int]()
        mut si := 0
        while si < list_size(salt):
            list_push(sb, salt[(si)])
            si = si + 1
        list_push(sb, (block_idx >> 24) & 255)
        list_push(sb, (block_idx >> 16) & 255)
        list_push(sb, (block_idx >> 8) & 255)
        list_push(sb, block_idx & 255)
        mut u := hmac_sha256(pass_bytes, sb)
        t := vector[int]()
        mut ti := 0
        while ti < 32:
            list_push(t, u[(ti)])
            ti = ti + 1
        mut iter := 1
        while iter < c:
            u = hmac_sha256(pass_bytes, u)
            mut k := 0
            while k < 32:
                t[(k)] = t[(k)] ^ u[(k)]
                k = k + 1
            iter = iter + 1
        mut j := 0
        while j < 32 and list_size(out) < dk_len:
            list_push(out, t[(j)])
            j = j + 1
        block_idx = block_idx + 1
    return out

fn _sc_le32_p(p: ptr, off: int) -> int:
    b0 := ptr_read_u8(ptr_add(p, off)) & 255
    b1 := ptr_read_u8(ptr_add(p, off + 1)) & 255
    b2 := ptr_read_u8(ptr_add(p, off + 2)) & 255
    b3 := ptr_read_u8(ptr_add(p, off + 3)) & 255
    return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)

fn _sc_st_le32_p(p: ptr, off: int, v: int):
    ptr_write_u8(ptr_add(p, off), v & 255)
    ptr_write_u8(ptr_add(p, off + 1), (v >> 8) & 255)
    ptr_write_u8(ptr_add(p, off + 2), (v >> 16) & 255)
    ptr_write_u8(ptr_add(p, off + 3), (v >> 24) & 255)

fn _sc_rotl32(v: int, r: int) -> int:
    u := v & 4294967295
    return ((u << r) | (u >> (32 - r))) & 4294967295

fn _sc_salsa20_8(b_ptr: ptr):
    x := mem_alloc(64)
    z := mem_alloc(64)
    mut i := 0
    while i < 16:
        v := _sc_le32_p(b_ptr, i * 4)
        _sc_st_le32_p(x, i * 4, v)
        _sc_st_le32_p(z, i * 4, v)
        i = i + 1
    mut rnd := 0
    while rnd < 4:
        // Column round
        mut t := (_sc_le32_p(z, 0) + _sc_le32_p(z, 48)) & 4294967295
        _sc_st_le32_p(z, 16, _sc_le32_p(z, 16) ^ _sc_rotl32(t, 7))
        t = (_sc_le32_p(z, 16) + _sc_le32_p(z, 0)) & 4294967295
        _sc_st_le32_p(z, 32, _sc_le32_p(z, 32) ^ _sc_rotl32(t, 9))
        t = (_sc_le32_p(z, 32) + _sc_le32_p(z, 16)) & 4294967295
        _sc_st_le32_p(z, 48, _sc_le32_p(z, 48) ^ _sc_rotl32(t, 13))
        t = (_sc_le32_p(z, 48) + _sc_le32_p(z, 32)) & 4294967295
        _sc_st_le32_p(z, 0, _sc_le32_p(z, 0) ^ _sc_rotl32(t, 18))

        t = (_sc_le32_p(z, 20) + _sc_le32_p(z, 4)) & 4294967295
        _sc_st_le32_p(z, 36, _sc_le32_p(z, 36) ^ _sc_rotl32(t, 7))
        t = (_sc_le32_p(z, 36) + _sc_le32_p(z, 20)) & 4294967295
        _sc_st_le32_p(z, 52, _sc_le32_p(z, 52) ^ _sc_rotl32(t, 9))
        t = (_sc_le32_p(z, 52) + _sc_le32_p(z, 36)) & 4294967295
        _sc_st_le32_p(z, 4, _sc_le32_p(z, 4) ^ _sc_rotl32(t, 13))
        t = (_sc_le32_p(z, 4) + _sc_le32_p(z, 52)) & 4294967295
        _sc_st_le32_p(z, 20, _sc_le32_p(z, 20) ^ _sc_rotl32(t, 18))

        t = (_sc_le32_p(z, 40) + _sc_le32_p(z, 24)) & 4294967295
        _sc_st_le32_p(z, 56, _sc_le32_p(z, 56) ^ _sc_rotl32(t, 7))
        t = (_sc_le32_p(z, 56) + _sc_le32_p(z, 40)) & 4294967295
        _sc_st_le32_p(z, 8, _sc_le32_p(z, 8) ^ _sc_rotl32(t, 9))
        t = (_sc_le32_p(z, 8) + _sc_le32_p(z, 56)) & 4294967295
        _sc_st_le32_p(z, 24, _sc_le32_p(z, 24) ^ _sc_rotl32(t, 13))
        t = (_sc_le32_p(z, 24) + _sc_le32_p(z, 8)) & 4294967295
        _sc_st_le32_p(z, 40, _sc_le32_p(z, 40) ^ _sc_rotl32(t, 18))

        t = (_sc_le32_p(z, 60) + _sc_le32_p(z, 44)) & 4294967295
        _sc_st_le32_p(z, 12, _sc_le32_p(z, 12) ^ _sc_rotl32(t, 7))
        t = (_sc_le32_p(z, 12) + _sc_le32_p(z, 60)) & 4294967295
        _sc_st_le32_p(z, 28, _sc_le32_p(z, 28) ^ _sc_rotl32(t, 9))
        t = (_sc_le32_p(z, 28) + _sc_le32_p(z, 12)) & 4294967295
        _sc_st_le32_p(z, 44, _sc_le32_p(z, 44) ^ _sc_rotl32(t, 13))
        t = (_sc_le32_p(z, 44) + _sc_le32_p(z, 28)) & 4294967295
        _sc_st_le32_p(z, 60, _sc_le32_p(z, 60) ^ _sc_rotl32(t, 18))

        // Row round
        t = (_sc_le32_p(z, 0) + _sc_le32_p(z, 12)) & 4294967295
        _sc_st_le32_p(z, 4, _sc_le32_p(z, 4) ^ _sc_rotl32(t, 7))
        t = (_sc_le32_p(z, 4) + _sc_le32_p(z, 0)) & 4294967295
        _sc_st_le32_p(z, 8, _sc_le32_p(z, 8) ^ _sc_rotl32(t, 9))
        t = (_sc_le32_p(z, 8) + _sc_le32_p(z, 4)) & 4294967295
        _sc_st_le32_p(z, 12, _sc_le32_p(z, 12) ^ _sc_rotl32(t, 13))
        t = (_sc_le32_p(z, 12) + _sc_le32_p(z, 8)) & 4294967295
        _sc_st_le32_p(z, 0, _sc_le32_p(z, 0) ^ _sc_rotl32(t, 18))

        t = (_sc_le32_p(z, 20) + _sc_le32_p(z, 16)) & 4294967295
        _sc_st_le32_p(z, 24, _sc_le32_p(z, 24) ^ _sc_rotl32(t, 7))
        t = (_sc_le32_p(z, 24) + _sc_le32_p(z, 20)) & 4294967295
        _sc_st_le32_p(z, 28, _sc_le32_p(z, 28) ^ _sc_rotl32(t, 9))
        t = (_sc_le32_p(z, 28) + _sc_le32_p(z, 24)) & 4294967295
        _sc_st_le32_p(z, 16, _sc_le32_p(z, 16) ^ _sc_rotl32(t, 13))
        t = (_sc_le32_p(z, 16) + _sc_le32_p(z, 28)) & 4294967295
        _sc_st_le32_p(z, 20, _sc_le32_p(z, 20) ^ _sc_rotl32(t, 18))

        t = (_sc_le32_p(z, 40) + _sc_le32_p(z, 36)) & 4294967295
        _sc_st_le32_p(z, 44, _sc_le32_p(z, 44) ^ _sc_rotl32(t, 7))
        t = (_sc_le32_p(z, 44) + _sc_le32_p(z, 40)) & 4294967295
        _sc_st_le32_p(z, 32, _sc_le32_p(z, 32) ^ _sc_rotl32(t, 9))
        t = (_sc_le32_p(z, 32) + _sc_le32_p(z, 44)) & 4294967295
        _sc_st_le32_p(z, 36, _sc_le32_p(z, 36) ^ _sc_rotl32(t, 13))
        t = (_sc_le32_p(z, 36) + _sc_le32_p(z, 32)) & 4294967295
        _sc_st_le32_p(z, 40, _sc_le32_p(z, 40) ^ _sc_rotl32(t, 18))

        t = (_sc_le32_p(z, 60) + _sc_le32_p(z, 56)) & 4294967295
        _sc_st_le32_p(z, 48, _sc_le32_p(z, 48) ^ _sc_rotl32(t, 7))
        t = (_sc_le32_p(z, 48) + _sc_le32_p(z, 60)) & 4294967295
        _sc_st_le32_p(z, 52, _sc_le32_p(z, 52) ^ _sc_rotl32(t, 9))
        t = (_sc_le32_p(z, 52) + _sc_le32_p(z, 48)) & 4294967295
        _sc_st_le32_p(z, 56, _sc_le32_p(z, 56) ^ _sc_rotl32(t, 13))
        t = (_sc_le32_p(z, 56) + _sc_le32_p(z, 52)) & 4294967295
        _sc_st_le32_p(z, 60, _sc_le32_p(z, 60) ^ _sc_rotl32(t, 18))
        rnd = rnd + 1
    i = 0
    while i < 16:
        sumv := (_sc_le32_p(z, i * 4) + _sc_le32_p(x, i * 4)) & 4294967295
        _sc_st_le32_p(b_ptr, i * 4, sumv)
        i = i + 1
    mem_free(x)
    mem_free(z)

fn _sc_blockmix(b_ptr: ptr, y_ptr: ptr, x_ptr: ptr, r: int):
    mem_copy(x_ptr, ptr_add(b_ptr, (2 * r - 1) * 64), 64)
    mut i := 0
    while i < 2 * r:
        bi := ptr_add(b_ptr, i * 64)
        mut k := 0
        while k < 64:
            v := (ptr_read_u8(ptr_add(x_ptr, k)) ^ ptr_read_u8(ptr_add(bi, k))) & 255
            ptr_write_u8(ptr_add(x_ptr, k), v)
            k = k + 1
        _sc_salsa20_8(x_ptr)
        dst_idx := if (i & 1) == 0: i / 2 else: r + (i / 2)
        mem_copy(ptr_add(y_ptr, dst_idx * 64), x_ptr, 64)
        i = i + 1
    mem_copy(b_ptr, y_ptr, 128 * r)

fn _sc_romix(b_ptr: ptr, N: int, r: int):
    bs := 128 * r
    v_ptr := mem_alloc(N * bs)
    y_ptr := mem_alloc(bs)
    x_ptr := mem_alloc(64)
    mut i := 0
    while i < N:
        mem_copy(ptr_add(v_ptr, i * bs), b_ptr, bs)
        _sc_blockmix(b_ptr, y_ptr, x_ptr, r)
        i = i + 1
    i = 0
    while i < N:
        j := _sc_le32_p(b_ptr, (2 * r - 1) * 64) & (N - 1)
        vj := ptr_add(v_ptr, j * bs)
        mut k := 0
        while k < bs:
            xv := (ptr_read_u8(ptr_add(b_ptr, k)) ^ ptr_read_u8(ptr_add(vj, k))) & 255
            ptr_write_u8(ptr_add(b_ptr, k), xv)
            k = k + 1
        _sc_blockmix(b_ptr, y_ptr, x_ptr, r)
        i = i + 1
    cc_wipe_ptr(v_ptr, N * bs)
    cc_wipe_ptr(y_ptr, bs)
    cc_wipe_ptr(x_ptr, 64)
    mem_free(v_ptr)
    mem_free(y_ptr)
    mem_free(x_ptr)

fn cc_scrypt_bytes(&pass_bytes: vector[int], &salt: vector[int], N: int, r: int, p: int, dk_len: int) -> vector[int]:
    bs := 128 * r
    b_vec := cc_pbkdf2_hmac_sha256(pass_bytes, salt, 1, p * bs)
    b_ptr := mem_alloc(p * bs)
    mut i := 0
    while i < p * bs:
        ptr_write_u8(ptr_add(b_ptr, i), b_vec[(i)] & 255)
        i = i + 1
    cc_wipe_bytes(b_vec)
    mut pi := 0
    while pi < p:
        _sc_romix(ptr_add(b_ptr, pi * bs), N, r)
        pi = pi + 1
    b_mixed := vector[int]()
    i = 0
    while i < p * bs:
        list_push(b_mixed, ptr_read_u8(ptr_add(b_ptr, i)) & 255)
        i = i + 1
    cc_wipe_ptr(b_ptr, p * bs)
    mem_free(b_ptr)
    out := cc_pbkdf2_hmac_sha256(pass_bytes, b_mixed, 1, dk_len)
    cc_wipe_bytes(b_mixed)
    return out

fn cc_derive_key32_scrypt(pass: string, &salt16: vector[int], N: int) -> vector[int]:
    pb := str_to_bytes(pass)
    k := cc_scrypt_bytes(pb, salt16, N, 8, 1, 32)
    cc_wipe_bytes(pb)
    return k

// --- Streaming Chunked AEAD (CLCRYPT3) + stdin/stdout ("-") ---
fn _cc_be32_write(p: ptr, off: int, v: int):
    ptr_write_u8(ptr_add(p, off), (v >> 24) & 255)
    ptr_write_u8(ptr_add(p, off + 1), (v >> 16) & 255)
    ptr_write_u8(ptr_add(p, off + 2), (v >> 8) & 255)
    ptr_write_u8(ptr_add(p, off + 3), v & 255)

fn _cc_be32_read(p: ptr, off: int) -> int:
    b0 := ptr_read_u8(ptr_add(p, off)) & 255
    b1 := ptr_read_u8(ptr_add(p, off + 1)) & 255
    b2 := ptr_read_u8(ptr_add(p, off + 2)) & 255
    b3 := ptr_read_u8(ptr_add(p, off + 3)) & 255
    return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3

fn _cc_chunk_nonce(&base12: vector[int], idx: int) -> vector[int]:
    n := vector[int]()
    mut i := 0
    while i < 8:
        list_push(n, base12[(i)])
        i = i + 1
    list_push(n, base12[(8)] ^ ((idx >> 24) & 255))
    list_push(n, base12[(9)] ^ ((idx >> 16) & 255))
    list_push(n, base12[(10)] ^ ((idx >> 8) & 255))
    list_push(n, base12[(11)] ^ (idx & 255))
    return n

fn _cc_chunk_aad(idx: int, is_final: int) -> vector[int]:
    aad := str_to_bytes("CLCRYPT3")
    list_push(aad, (idx >> 24) & 255)
    list_push(aad, (idx >> 16) & 255)
    list_push(aad, (idx >> 8) & 255)
    list_push(aad, idx & 255)
    list_push(aad, is_final & 255)
    return aad

fn cc_is_clcrypt3(path: string) -> int:
    if path == "-":
        return 0
    fp := fopen(str_cstr(path), str_cstr("rb"))
    if fp == null:
        return 0
    hdr := mem_alloc(12)
    got := fread(hdr, 1, 8, fp)
    fclose(fp)
    mut is_match := 0
    if got == 8:
        if ptr_read_u8(hdr) == 67 and ptr_read_u8(ptr_add(hdr, 1)) == 76 and ptr_read_u8(ptr_add(hdr, 2)) == 67 and ptr_read_u8(ptr_add(hdr, 3)) == 82 and ptr_read_u8(ptr_add(hdr, 4)) == 89 and ptr_read_u8(ptr_add(hdr, 5)) == 80 and ptr_read_u8(ptr_add(hdr, 6)) == 84 and ptr_read_u8(ptr_add(hdr, 7)) == 51:
            is_match = 1
    mem_free(hdr)
    return is_match

fn cc_stream_encrypt(in_path: string, out_path: string, pass: string, cipher: string, use_scrypt: int, param: int, &err: string) -> int:
    mut in_fp := null
    if in_path == "-":
        in_fp = fdopen(0, str_cstr("rb"))
    else:
        in_fp = fopen(str_cstr(in_path), str_cstr("rb"))
    if in_fp == null:
        err = "Cannot open input: " + in_path
        return 0
    mut out_fp := null
    if out_path == "-":
        out_fp = fdopen(1, str_cstr("wb"))
    else:
        out_fp = fopen(str_cstr(out_path), str_cstr("wb"))
    if out_fp == null:
        if in_path != "-":
            fclose(in_fp)
        err = "Cannot open output: " + out_path
        return 0

    salt16 := cc_random_bytes(16)
    nonce12 := cc_random_bytes(12)
    if list_size(salt16) != 16 or list_size(nonce12) != 12:
        if in_path != "-":
            fclose(in_fp)
        if out_path != "-":
            fclose(out_fp)
        err = "CSPRNG failure (/dev/urandom unavailable)"
        return 0

    cid := if cipher == "aes" or cipher == "aes128" or cipher == "aes128-gcm": 2 else: 1
    kid := if use_scrypt == 1: 1 else: 2
    key32 := if kid == 1: cc_derive_key32_scrypt(pass, salt16, param) else: cc_derive_key32_rounds(pass, salt16, param)
    key16 := vector[int]()
    mut ki := 0
    while ki < 16:
        list_push(key16, key32[(ki)])
        ki = ki + 1

    hdr := mem_alloc(42)
    magic := str_to_bytes("CLCRYPT3")
    mut mi := 0
    while mi < 8:
        ptr_write_u8(ptr_add(hdr, mi), magic[(mi)])
        mi = mi + 1
    ptr_write_u8(ptr_add(hdr, 8), cid)
    ptr_write_u8(ptr_add(hdr, 9), kid)
    _cc_be32_write(hdr, 10, param)
    mut si := 0
    while si < 16:
        ptr_write_u8(ptr_add(hdr, 14 + si), salt16[(si)])
        si = si + 1
    mut ni := 0
    while ni < 12:
        ptr_write_u8(ptr_add(hdr, 30 + ni), nonce12[(ni)])
        ni = ni + 1
    fwrite(hdr, 1, 42, out_fp)
    mem_free(hdr)

    chunk_sz := 65536
    in_buf := mem_alloc(chunk_sz + 4)
    out_buf := mem_alloc(chunk_sz + 32)
    mut idx := 0
    mut done := 0
    while done == 0:
        got := fread(in_buf, 1, chunk_sz, in_fp)
        is_final := if got < chunk_sz: 1 else: 0
        pt := vector[int]()
        mut bi := 0
        while bi < got:
            list_push(pt, ptr_read_u8(ptr_add(in_buf, bi)) & 255)
            bi = bi + 1
        cn := _cc_chunk_nonce(nonce12, idx)
        caad := _cc_chunk_aad(idx, is_final)
        ct_tag := if cid == 2: aes128_gcm_seal(key16, cn, caad, pt) else: chacha20_poly1305_seal(key32, cn, caad, pt)
        cc_wipe_bytes(pt)
        ct_len := list_size(ct_tag)
        _cc_be32_write(out_buf, 0, ct_len)
        ptr_write_u8(ptr_add(out_buf, 4), is_final)
        mut ci := 0
        while ci < ct_len:
            ptr_write_u8(ptr_add(out_buf, 5 + ci), ct_tag[(ci)] & 255)
            ci = ci + 1
        fwrite(out_buf, 1, 5 + ct_len, out_fp)
        idx = idx + 1
        if is_final == 1:
            done = 1

    cc_wipe_bytes(key32)
    cc_wipe_bytes(key16)
    cc_wipe_ptr(in_buf, chunk_sz + 4)
    cc_wipe_ptr(out_buf, chunk_sz + 32)
    mem_free(in_buf)
    mem_free(out_buf)
    if in_path != "-":
        fclose(in_fp)
    if out_path != "-":
        fclose(out_fp)
    return 1

fn cc_stream_decrypt(in_path: string, out_path: string, pass: string, &err: string) -> int:
    mut in_fp := null
    if in_path == "-":
        in_fp = fdopen(0, str_cstr("rb"))
    else:
        in_fp = fopen(str_cstr(in_path), str_cstr("rb"))
    if in_fp == null:
        err = "Cannot open input: " + in_path
        return 0

    hdr := mem_alloc(42)
    hgot := fread(hdr, 1, 42, in_fp)
    if hgot != 42:
        mem_free(hdr)
        if in_path != "-":
            fclose(in_fp)
        err = "Truncated CLCRYPT3 header"
        return 0
    if ptr_read_u8(hdr) != 67 or ptr_read_u8(ptr_add(hdr, 1)) != 76 or ptr_read_u8(ptr_add(hdr, 2)) != 67 or ptr_read_u8(ptr_add(hdr, 3)) != 82 or ptr_read_u8(ptr_add(hdr, 4)) != 89 or ptr_read_u8(ptr_add(hdr, 5)) != 80 or ptr_read_u8(ptr_add(hdr, 6)) != 84 or ptr_read_u8(ptr_add(hdr, 7)) != 51:
        mem_free(hdr)
        if in_path != "-":
            fclose(in_fp)
        err = "Invalid CLCRYPT3 magic"
        return 0

    cid := ptr_read_u8(ptr_add(hdr, 8)) & 255
    kid := ptr_read_u8(ptr_add(hdr, 9)) & 255
    param := _cc_be32_read(hdr, 10)
    if (cid != 1 and cid != 2) or (kid != 1 and kid != 2) or param < 1 or param > 1048576:
        mem_free(hdr)
        if in_path != "-":
            fclose(in_fp)
        err = "Unsupported CLCRYPT3 cipher or KDF parameters"
        return 0

    salt16 := vector[int]()
    mut si := 0
    while si < 16:
        list_push(salt16, ptr_read_u8(ptr_add(hdr, 14 + si)) & 255)
        si = si + 1
    nonce12 := vector[int]()
    mut ni := 0
    while ni < 12:
        list_push(nonce12, ptr_read_u8(ptr_add(hdr, 30 + ni)) & 255)
        ni = ni + 1
    mem_free(hdr)

    mut out_fp := null
    if out_path == "-":
        out_fp = fdopen(1, str_cstr("wb"))
    else:
        out_fp = fopen(str_cstr(out_path), str_cstr("wb"))
    if out_fp == null:
        if in_path != "-":
            fclose(in_fp)
        err = "Cannot open output: " + out_path
        return 0

    key32 := if kid == 1: cc_derive_key32_scrypt(pass, salt16, param) else: cc_derive_key32_rounds(pass, salt16, param)
    key16 := vector[int]()
    mut ki := 0
    while ki < 16:
        list_push(key16, key32[(ki)])
        ki = ki + 1

    ch_hdr := mem_alloc(8)
    ct_buf := mem_alloc(65536 + 32)
    pt_buf := mem_alloc(65536 + 4)
    mut idx := 0
    mut saw_final := 0
    mut fail := 0

    while saw_final == 0:
        cg := fread(ch_hdr, 1, 5, in_fp)
        if cg != 5:
            err = "Truncated encrypted stream (missing final chunk)"
            fail = 1
            break
        ct_len := _cc_be32_read(ch_hdr, 0)
        is_final := ptr_read_u8(ptr_add(ch_hdr, 4)) & 255
        if ct_len < 16 or ct_len > 65552 or (is_final != 0 and is_final != 1):
            err = "Corrupted chunk header"
            fail = 1
            break
        rg := fread(ct_buf, 1, ct_len, in_fp)
        if rg != ct_len:
            err = "Truncated chunk payload"
            fail = 1
            break
        ct_tag := vector[int]()
        mut ci := 0
        while ci < ct_len:
            list_push(ct_tag, ptr_read_u8(ptr_add(ct_buf, ci)) & 255)
            ci = ci + 1
        cn := _cc_chunk_nonce(nonce12, idx)
        caad := _cc_chunk_aad(idx, is_final)
        mut auth_ok := 0
        pt := if cid == 2: aes128_gcm_open(key16, cn, caad, ct_tag, auth_ok) else: chacha20_poly1305_open(key32, cn, caad, ct_tag, auth_ok)
        if auth_ok == 0:
            err = "Authentication failed: wrong password or tampered stream"
            fail = 1
            break
        pn := list_size(pt)
        mut pi := 0
        while pi < pn:
            ptr_write_u8(ptr_add(pt_buf, pi), pt[(pi)] & 255)
            pi = pi + 1
        if pn > 0:
            fwrite(pt_buf, 1, pn, out_fp)
        cc_wipe_bytes(pt)
        idx = idx + 1
        if is_final == 1:
            saw_final = 1

    cc_wipe_bytes(key32)
    cc_wipe_bytes(key16)
    cc_wipe_ptr(ch_hdr, 8)
    cc_wipe_ptr(ct_buf, 65536 + 32)
    cc_wipe_ptr(pt_buf, 65536 + 4)
    mem_free(ch_hdr)
    mem_free(ct_buf)
    mem_free(pt_buf)
    if in_path != "-":
        fclose(in_fp)
    if out_path != "-":
        fclose(out_fp)
    if fail == 1 or saw_final == 0:
        return 0
    return 1

// --- Hidden TTY Password Prompt (termios) ---
fn cc_prompt_pass(prompt: string) -> string:
    mut tty_fd := open(str_cstr("/dev/tty"), 0, 0)
    mut opened_tty := 1
    if tty_fd < 0:
        if isatty(0) == 0:
            return ""
        tty_fd = 0
        opened_tty = 0
    old_t := mem_alloc(128)
    new_t := mem_alloc(128)
    mem_set(old_t, 0, 128)
    mem_set(new_t, 0, 128)
    mut term_ok := 0
    if tcgetattr(tty_fd, old_t) == 0:
        mem_copy(new_t, old_t, 128)
        // Linux x86_64 glibc termios.c_lflag at offset 12, ECHO = 8
        lflag := _sc_le32_p(new_t, 12)
        _sc_st_le32_p(new_t, 12, lflag & (4294967295 ^ 8))
        tcsetattr(tty_fd, 0, new_t)
        term_ok = 1
    write(2, str_cstr(prompt), len(prompt))
    ch := mem_alloc(4)
    pw := vector[int]()
    while 1 == 1:
        r := read(tty_fd, ch, 1)
        if r <= 0:
            break
        b := ptr_read_u8(ch) & 255
        if b == 10 or b == 13:
            break
        list_push(pw, b)
    if term_ok == 1:
        tcsetattr(tty_fd, 0, old_t)
    write(2, str_cstr("\n"), 1)
    if opened_tty == 1:
        close(tty_fd)
    res := bytes_to_str(pw)
    cc_wipe_bytes(pw)
    cc_wipe_ptr(old_t, 128)
    cc_wipe_ptr(new_t, 128)
    cc_wipe_ptr(ch, 4)
    mem_free(old_t)
    mem_free(new_t)
    mem_free(ch)
    return res

// --- Encrypted Private Key Format (#CLUSTER_CRYPT_KEY v1) ---
fn cc_seal_privkey_hex(priv_hex: string, pass: string, &ok: int) -> string:
    salt16 := cc_random_bytes(16)
    nonce12 := cc_random_bytes(12)
    if list_size(salt16) != 16 or list_size(nonce12) != 12:
        ok = 0
        return ""
    N := 16384
    key32 := cc_derive_key32_scrypt(pass, salt16, N)
    pt := str_to_bytes(str_trim(priv_hex))
    aad := str_to_bytes("CLUSTER_CRYPT_KEY_v1")
    ct_tag := chacha20_poly1305_seal(key32, nonce12, aad, pt)
    cc_wipe_bytes(key32)
    cc_wipe_bytes(pt)
    ok = 1
    return "#CLUSTER_CRYPT_KEY v1 scrypt " + str(N) + " " + bytes_to_hex(salt16) + " " + bytes_to_hex(nonce12) + " " + cc_bytes_to_b64(ct_tag) + "\n"

fn cc_open_privkey_hex(key_txt: string, pass: string, &ok: int, &err: string) -> string:
    t := str_trim(key_txt)
    if str_starts_with(t, "#CLUSTER_CRYPT_KEY v1 ") == 0:
        ok = 1
        return t
    if pass == "":
        ok = 0
        err = "Private key is encrypted; provide password via -p, --pass-file, or CLUSTER_CRYPT_PASS"
        return ""
    mut pos := 22
    n := len(t)
    parts := vector[string]()
    mut k := 0
    while k < 5:
        while pos < n and byte_at(t, pos) == 32: pos = pos + 1
        s0 := pos
        while pos < n and byte_at(t, pos) != 32: pos = pos + 1
        tok := substring(t, s0, pos - s0)
        if tok == "":
            ok = 0; err = "Malformed encrypted key header"; return ""
        list_push(parts, tok)
        k = k + 1
    if parts[(0)] != "scrypt":
        ok = 0; err = "Unsupported key KDF: " + parts[(0)]; return ""
    N := int(parts[(1)])
    salt16 := hex_to_bytes(parts[(2)])
    nonce12 := hex_to_bytes(parts[(3)])
    mut b_ok := 0
    ct_tag := cc_b64_to_bytes(parts[(4)], b_ok)
    if N < 1 or N > 1048576 or list_size(salt16) != 16 or list_size(nonce12) != 12 or b_ok == 0 or list_size(ct_tag) < 16:
        ok = 0; err = "Corrupted encrypted private key"; return ""
    key32 := cc_derive_key32_scrypt(pass, salt16, N)
    aad := str_to_bytes("CLUSTER_CRYPT_KEY_v1")
    mut auth_ok := 0
    pt := chacha20_poly1305_open(key32, nonce12, aad, ct_tag, auth_ok)
    cc_wipe_bytes(key32)
    if auth_ok == 0:
        ok = 0; err = "Failed to decrypt private key: wrong password"; return ""
    out := bytes_to_str(pt)
    cc_wipe_bytes(pt)
    ok = 1
    return out

// --- Official RFC / NIST Known-Answer Self-Test ---
fn cc_run_self_test() -> int:
    mut fails := 0

    // 1. SHA-256 (NIST FIPS 180-4: "abc")
    s256 := sha256("abc")
    if s256 != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad":
        put "[FAIL] SHA-256 NIST vector"
        fails = fails + 1
    else:
        put "[PASS] SHA-256 (NIST FIPS 180-4)"

    // 2. HMAC-SHA256 (RFC 4231 Test Case 2)
    hk := str_to_bytes("Jefe")
    hm := str_to_bytes("what do ya want for nothing?")
    hmac_res := bytes_to_hex(hmac_sha256(hk, hm))
    if hmac_res != "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843":
        put "[FAIL] HMAC-SHA256 RFC 4231 vector"
        fails = fails + 1
    else:
        put "[PASS] HMAC-SHA256 (RFC 4231)"

    // 3. scrypt (RFC 7914 Test Vector 1: P="", S="", N=16, r=1, p=1, dkLen=64)
    sp := vector[int]()
    ss := vector[int]()
    sc_res := bytes_to_hex(cc_scrypt_bytes(sp, ss, 16, 1, 1, 64))
    if sc_res != "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906":
        put "[FAIL] scrypt RFC 7914 vector: got " + sc_res
        fails = fails + 1
    else:
        put "[PASS] scrypt (RFC 7914)"

    // 4. ChaCha20-Poly1305 (RFC 8439 Section 2.8.2)
    cc_k := hex_to_bytes("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    cc_n := hex_to_bytes("070000004041424344454647")
    cc_aad := hex_to_bytes("50515253c0c1c2c3c4c5c6c7")
    cc_pt := str_to_bytes("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
    cc_ct := bytes_to_hex(chacha20_poly1305_seal(cc_k, cc_n, cc_aad, cc_pt))
    cc_exp := "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691"
    if cc_ct != cc_exp:
        put "[FAIL] ChaCha20-Poly1305 RFC 8439 vector"
        fails = fails + 1
    else:
        put "[PASS] ChaCha20-Poly1305 (RFC 8439)"

    // 5. AES-128-GCM (NIST SP 800-38D Test Case 2)
    ag_k := hex_to_bytes("00000000000000000000000000000000")
    ag_n := hex_to_bytes("000000000000000000000000")
    ag_aad := vector[int]()
    ag_pt := hex_to_bytes("00000000000000000000000000000000")
    ag_ct := bytes_to_hex(aes128_gcm_seal(ag_k, ag_n, ag_aad, ag_pt))
    if ag_ct != "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf":
        put "[FAIL] AES-128-GCM NIST SP 800-38D vector"
        fails = fails + 1
    else:
        put "[PASS] AES-128-GCM (NIST SP 800-38D)"

    // 6. X25519 (RFC 7748 Section 6.1)
    x_a := hex_to_bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    x_pub := bytes_to_hex(x25519_base(x_a))
    if x_pub != "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a":
        put "[FAIL] X25519 RFC 7748 vector"
        fails = fails + 1
    else:
        put "[PASS] X25519 (RFC 7748)"

    // 7. SHA3-256 (NIST FIPS 202: "") & BLAKE3 (official vector: "")
    s3 := cc_hash_bytes(vector[int](), "sha3")
    if s3 != "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a":
        put "[FAIL] SHA3-256 NIST FIPS 202 vector"
        fails = fails + 1
    else:
        put "[PASS] SHA3-256 (NIST FIPS 202)"

    b3 := cc_hash_bytes(vector[int](), "blake3")
    if b3 != "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262":
        put "[FAIL] BLAKE3 official vector"
        fails = fails + 1
    else:
        put "[PASS] BLAKE3 (Official Test Vector)"

    // 8. Ed25519 (std.crypto SHAKE256-Ed25519 sign/verify + tamper rejection)
    ed_sk := hex_to_bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    ed_pk := ed25519_pk_from_seed(ed_sk)
    ed_msg := str_to_bytes("cluster-crypt-kat")
    ed_bad := str_to_bytes("cluster-crypt-tamper")
    ed_sig := ed25519_sign(ed_sk, ed_msg)
    if ed25519_verify(ed_pk, ed_msg, ed_sig) != 1 or ed25519_verify(ed_pk, ed_bad, ed_sig) != 0:
        put "[FAIL] Ed25519 sign/verify round-trip"
        fails = fails + 1
    else:
        put "[PASS] Ed25519 (sign/verify + tamper rejection)"

    return fails
