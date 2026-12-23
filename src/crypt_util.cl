// Pure-Cluster Cryptographic Helpers for cluster-crypt (ChaCha20-Poly1305, AES-GCM, HKDF, Ed25519, BLAKE3, SHA-256/SHA-3, Base64/Hex).

import std.strings
import std.strbuf
import std.sysutil
import std.crypto

extern fn fopen(path: ptr, mode: ptr) -> ptr
extern fn fread(buf: ptr, sz: int, cnt: int, fp: ptr) -> int
extern fn fwrite(buf: ptr, sz: int, cnt: int, fp: ptr) -> int
extern fn fclose(fp: ptr) -> int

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
    mut seed := sys_time_ms() ^ (sys_mono_ms() * 1315423911)
    while list_size(out) < n:
        seed = seed * 6364136223846793005 + 1442695040888963407
        list_push(out, (seed >> 24) & 255)
    return out

fn cc_derive_key32(pass: string, &salt16: vector[int]) -> vector[int]:
    salt_hex := bytes_to_hex(salt16)
    mut acc := sha256(salt_hex + ":" + pass)
    mut r := 0
    while r < 256:
        acc = sha256(acc + ":" + salt_hex)
        r = r + 1
    ikm := str_to_bytes(acc)
    prk := hkdf_extract(salt16, ikm)
    info := str_to_bytes("cluster-crypt-v1")
    return hkdf_expand(prk, info, 32)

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

fn cc_encrypt_bytes(&pt: vector[int], pass: string, cipher: string) -> string:
    salt16 := cc_random_bytes(16)
    nonce12 := cc_random_bytes(12)
    key32 := cc_derive_key32(pass, salt16)
    aad := str_to_bytes("CLUSTER_CRYPT_v1")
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
    return "#CLUSTER_CRYPT v1 " + cname + " " + bytes_to_hex(salt16) + " " + bytes_to_hex(nonce12) + " " + cc_bytes_to_b64(ct_tag) + "\n"

fn cc_decrypt_text(enc_txt: string, pass: string, &ok: int, &err: string) -> vector[int]:
    t := str_trim(enc_txt)
    if str_starts_with(t, "#CLUSTER_CRYPT v1 ") == 0:
        ok = 0
        err = "Invalid #CLUSTER_CRYPT v1 file header"
        return vector[int]()
    // Split 4 space-separated fields after "#CLUSTER_CRYPT v1 "
    mut pos := 18
    n := len(t)
    parts := vector[string]()
    mut k := 0
    while k < 4:
        while pos < n and byte_at(t, pos) == 32: pos = pos + 1
        s0 := pos
        while pos < n and byte_at(t, pos) != 32: pos = pos + 1
        list_push(parts, substring(t, s0, pos - s0))
        k = k + 1
    if list_size(parts) < 4:
        ok = 0
        err = "Malformed encrypted header"
        return vector[int]()
    cname := parts[(0)]
    salt16 := hex_to_bytes(parts[(1)])
    nonce12 := hex_to_bytes(parts[(2)])
    if list_size(salt16) != 16 or list_size(nonce12) != 12:
        ok = 0
        err = "Corrupted salt/nonce"
        return vector[int]()
    mut b_ok := 0
    ct_tag := cc_b64_to_bytes(parts[(3)], b_ok)
    if b_ok == 0 or list_size(ct_tag) < 16:
        ok = 0
        err = "Corrupted ciphertext payload"
        return vector[int]()
    key32 := cc_derive_key32(pass, salt16)
    aad := str_to_bytes("CLUSTER_CRYPT_v1")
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
