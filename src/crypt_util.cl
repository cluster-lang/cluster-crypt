// Pure-Cluster Cryptographic Helpers for cluster-crypt (ChaCha20-Poly1305, AES-GCM, HKDF, Ed25519, BLAKE3, SHA-256/SHA-3, Base64/Hex).

import std.strings
import std.strbuf
import std.sysutil
import std.crypto

extern fn fopen(path: ptr, mode: ptr) -> ptr
extern fn fread(buf: ptr, sz: int, cnt: int, fp: ptr) -> int
extern fn fwrite(buf: ptr, sz: int, cnt: int, fp: ptr) -> int
extern fn fclose(fp: ptr) -> int
extern fn chmod(path: ptr, mode: i32) -> i32
extern fn getenv(name: ptr) -> ptr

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
