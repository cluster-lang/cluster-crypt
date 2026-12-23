// CLI Entry Point for cluster-crypt (Zero-Dependency Pure-Cluster Crypto Tool).

import std.sysutil
import std.strings
import std.crypto
import src.crypt_util

fn print_usage():
    put "cluster-crypt 1.1.0 - Zero-Dependency Pure-Cluster Cryptography CLI"
    put ""
    put "USAGE:"
    put "  cluster-crypt hash <file|dir...> [-r] [--algo sha256|sha3|blake3|sha1] [--json]"
    put "  cluster-crypt check <checksums_file> [--algo sha256|sha3|blake3]"
    put "  cluster-crypt encrypt <in> -o <out.ccrypt> [-p <pass> | --pass-file <f>] [--cipher chacha20|aes] [--rounds N]"
    put "  cluster-crypt decrypt <in.ccrypt> -o <out> [-p <pass> | --pass-file <f>]"
    put "  cluster-crypt x25519-keygen -o <prefix>       (writes <prefix>.xkey [0600] & <prefix>.xpub)"
    put "  cluster-crypt seal <file> -k <recip.xpub> -o <file.xenc>  (asymmetric X25519+ChaCha20-Poly1305)"
    put "  cluster-crypt open <file.xenc> -k <priv.xkey> -o <out>"
    put "  cluster-crypt hmac <file> [-p <secret> | --pass-file <f>]"
    put "  cluster-crypt keygen -o <key_prefix>          (writes <prefix>.key [0600] & <prefix>.pub)"
    put "  cluster-crypt sign <file> -k <prefix.key> -o <file.sig>"
    put "  cluster-crypt verify <file> <file.sig> -k <prefix.pub>"
    put "  cluster-crypt encode <text> [--hex|--b64]"
    put "  cluster-crypt decode <text> [--hex|--b64]"
    put "  cluster-crypt rand [--bytes N] [--hex|--b64]"
    put "  cluster-crypt uuid                            (generate cryptographic UUID v4)"

fn cc_hash_path(p: string, algo: string, json_out: int, recursive: int) -> int:
    if recursive == 1 and fs_is_dir(p) == 1:
        entries := fs_list_dir(p)
        mut ei := 0
        while ei < len(entries):
            name := entries[ei]
            if name != "." and name != "..":
                mut full := p + "/" + name
                if len(p) > 0 and byte_at(p, len(p) - 1) == 47:
                    full = p + name
                rc := cc_hash_path(full, algo, json_out, recursive)
                if rc != 0:
                    return rc
            ei = ei + 1
        return 0
    mut ok := 0
    data := cc_read_bytes(p, ok)
    if ok == 0:
        put "Error: cannot read " + p
        return 1
    digest := cc_hash_bytes(data, algo)
    if json_out == 1:
        put "{\"file\":\"" + p + "\",\"algo\":\"" + algo + "\",\"digest\":\"" + digest + "\"}"
    else:
        put digest + "  " + p
    return 0

fn main() -> int:
    if sys_argc() == 0 or sys_arg_has("-h") == 1 or sys_arg_has("--help") == 1:
        print_usage()
        return 0
    if sys_arg_has("-V") == 1 or sys_arg_has("--version") == 1:
        put "cluster-crypt 1.0.0 (pure Cluster)"
        return 0

    cmd := sys_arg(0)
    mut algo := "sha256"
    mut cipher := "chacha20"
    mut pass := ""
    mut pass_file := ""
    mut rounds := 10000
    mut out_path := ""
    mut key_path := ""
    mut fmt := "hex"
    mut nbytes := 32
    mut json_out := 0
    mut recursive := 0
    pos_args := vector[string]()

    argc := sys_argc()
    mut i := 1
    while i < argc:
        a := sys_arg(i)
        if a == "--algo" or a == "-a":
            if i + 1 >= argc:
                put "Error: missing value for " + a
                return 2
            i = i + 1; algo = sys_arg(i)
        elif a == "--cipher":
            if i + 1 >= argc:
                put "Error: missing value for --cipher"
                return 2
            i = i + 1; cipher = sys_arg(i)
        elif a == "-p" or a == "--password":
            if i + 1 >= argc:
                put "Error: missing value for " + a
                return 2
            i = i + 1; pass = sys_arg(i)
        elif a == "--pass-file":
            if i + 1 >= argc:
                put "Error: missing value for --pass-file"
                return 2
            i = i + 1; pass_file = sys_arg(i)
        elif a == "--rounds":
            if i + 1 >= argc:
                put "Error: missing value for --rounds"
                return 2
            i = i + 1; rounds = int(sys_arg(i))
        elif a == "-o" or a == "--output":
            if i + 1 >= argc:
                put "Error: missing value for " + a
                return 2
            i = i + 1; out_path = sys_arg(i)
        elif a == "-k" or a == "--key":
            if i + 1 >= argc:
                put "Error: missing value for " + a
                return 2
            i = i + 1; key_path = sys_arg(i)
        elif a == "--bytes" or a == "-n":
            if i + 1 >= argc:
                put "Error: missing value for " + a
                return 2
            i = i + 1; nbytes = int(sys_arg(i))
        elif a == "-r" or a == "--recursive":
            recursive = 1
        elif a == "--b64" or a == "--base64":
            fmt = "b64"
        elif a == "--hex":
            fmt = "hex"
        elif a == "--json":
            json_out = 1
        else:
            list_push(pos_args, a)
        i = i + 1

    if pass == "" and pass_file != "":
        if file_exists(pass_file) == 0:
            put "Error: password file not found: " + pass_file
            return 1
        pass = str_trim(file_read(pass_file))
    if pass == "":
        ep := getenv(str_cstr("CLUSTER_CRYPT_PASS"))
        if ep != null:
            pass = cstr_to_str(ep)

    if cmd == "hash":
        if list_size(pos_args) == 0:
            put "Error: missing input file(s)"
            return 2
        mut f := 0
        while f < list_size(pos_args):
            p := pos_args[(f)]
            rc := cc_hash_path(p, algo, json_out, recursive)
            if rc != 0:
                return rc
            f = f + 1
        return 0

    if cmd == "check":
        if list_size(pos_args) == 0:
            put "Error: missing checksum file"
            return 2
        raw := file_read(pos_args[(0)])
        mut fails := 0
        mut line_s := 0
        mut li := 0
        while li <= len(raw):
            if li == len(raw) or byte_at(raw, li) == 10:
                ln := str_trim(substring(raw, line_s, li - line_s))
                line_s = li + 1
                if ln != "":
                    mut sp := -1
                    mut k := 0
                    while k < len(ln):
                        if byte_at(ln, k) <= 32:
                            sp = k
                            break
                        k = k + 1
                    if sp > 0:
                        exp_h := substring(ln, 0, sp)
                        fpath := str_trim(substring(ln, sp, len(ln) - sp))
                        mut ok := 0
                        data := cc_read_bytes(fpath, ok)
                        if ok == 0:
                            put fpath + ": FAILED open"
                            fails = fails + 1
                        else:
                            got_h := cc_hash_bytes(data, algo)
                            if got_h == exp_h:
                                put fpath + ": OK"
                            else:
                                put fpath + ": FAILED"
                                fails = fails + 1
            li = li + 1
        return if fails > 0: 1 else: 0

    if cmd == "encrypt":
        if list_size(pos_args) == 0 or pass == "":
            put "Error: encrypt requires <file> and password (-p, --pass-file, or CLUSTER_CRYPT_PASS)"
            return 2
        in_p := pos_args[(0)]
        dst := if out_path != "": out_path else: in_p + ".ccrypt"
        mut ok := 0
        pt := cc_read_bytes(in_p, ok)
        if ok == 0:
            put "Error: cannot read " + in_p
            return 1
        enc := cc_encrypt_bytes_rounds(pt, pass, cipher, rounds)
        if enc == "":
            put "Error: OS CSPRNG unavailable"
            return 1
        file_write(dst, enc)
        put "[OK] Encrypted " + in_p + " -> " + dst
        return 0

    if cmd == "decrypt":
        if list_size(pos_args) == 0 or pass == "":
            put "Error: decrypt requires <file.ccrypt> and -p <password>"
            return 2
        in_p := pos_args[(0)]
        if file_exists(in_p) == 0:
            put "Error: file not found: " + in_p
            return 1
        enc_txt := file_read(in_p)
        mut ok := 0
        mut err := ""
        pt := cc_decrypt_text(enc_txt, pass, ok, err)
        if ok == 0:
            put "Error: " + err
            return 1
        if out_path != "":
            cc_write_bytes(out_path, pt)
            put "[OK] Decrypted " + in_p + " -> " + out_path
        else:
            put bytes_to_str(pt)
        return 0

    if cmd == "hmac":
        if list_size(pos_args) == 0 or pass == "":
            put "Error: hmac requires <file> and -p <secret>"
            return 2
        mut ok := 0
        data := cc_read_bytes(pos_args[(0)], ok)
        if ok == 0:
            put "Error: cannot read " + pos_args[(0)]
            return 1
        mac := hmac_sha256(str_to_bytes(pass), data)
        put bytes_to_hex(mac)
        return 0

    if cmd == "keygen":
        pref := if out_path != "": out_path else: "cluster_ed25519"
        seed := cc_random_bytes(32)
        if list_size(seed) != 32:
            put "Error: OS CSPRNG unavailable"
            return 1
        pk := ed25519_pk_from_seed(seed)
        file_write(pref + ".key", bytes_to_hex(seed) + "\n")
        chmod(str_cstr(pref + ".key"), 384) // 0600
        file_write(pref + ".pub", bytes_to_hex(pk) + "\n")
        put "[OK] Generated Ed25519 keypair: " + pref + ".key (0600) & " + pref + ".pub"
        return 0

    if cmd == "x25519-keygen":
        pref := if out_path != "": out_path else: "cluster_x25519"
        priv := cc_random_bytes(32)
        if list_size(priv) != 32:
            put "Error: OS CSPRNG unavailable"
            return 1
        pub := x25519_base(priv)
        file_write(pref + ".xkey", bytes_to_hex(priv) + "\n")
        chmod(str_cstr(pref + ".xkey"), 384) // 0600
        file_write(pref + ".xpub", bytes_to_hex(pub) + "\n")
        put "[OK] Generated X25519 keypair: " + pref + ".xkey (0600) & " + pref + ".xpub"
        return 0

    if cmd == "seal":
        if list_size(pos_args) == 0 or key_path == "":
            put "Error: seal requires <file> and -k <recip.xpub>"
            return 2
        in_p := pos_args[(0)]
        dst := if out_path != "": out_path else: in_p + ".xenc"
        mut ok := 0
        pt := cc_read_bytes(in_p, ok)
        if ok == 0:
            put "Error: cannot read " + in_p
            return 1
        pub_hex := file_read(key_path)
        mut s_ok := 0
        sealed := cc_x25519_seal_bytes(pt, pub_hex, s_ok)
        if s_ok == 0:
            put "Error: failed to seal (invalid .xpub key or CSPRNG)"
            return 1
        file_write(dst, sealed)
        put "[OK] Sealed " + in_p + " -> " + dst
        return 0

    if cmd == "open":
        if list_size(pos_args) == 0 or key_path == "":
            put "Error: open requires <file.xenc> and -k <priv.xkey>"
            return 2
        in_p := pos_args[(0)]
        if file_exists(in_p) == 0 or file_exists(key_path) == 0:
            put "Error: input or key file not found"
            return 1
        mut ok := 0
        mut err := ""
        pt := cc_x25519_open_text(file_read(in_p), file_read(key_path), ok, err)
        if ok == 0:
            put "Error: " + err
            return 1
        if out_path != "":
            cc_write_bytes(out_path, pt)
            put "[OK] Opened " + in_p + " -> " + out_path
        else:
            put bytes_to_str(pt)
        return 0

    if cmd == "uuid":
        u := cc_uuid_v4()
        if u == "":
            put "Error: OS CSPRNG unavailable"
            return 1
        put u
        return 0

    if cmd == "sign":
        if list_size(pos_args) == 0 or key_path == "":
            put "Error: sign requires <file> and -k <keyfile>"
            return 2
        if file_exists(key_path) == 0:
            put "Error: key file not found: " + key_path
            return 1
        seed := hex_to_bytes(str_trim(file_read(key_path)))
        if list_size(seed) != 32:
            put "Error: invalid 32-byte Ed25519 seed"
            return 1
        mut ok := 0
        msg := cc_read_bytes(pos_args[(0)], ok)
        if ok == 0:
            put "Error: cannot read " + pos_args[(0)]
            return 1
        sig := ed25519_sign(seed, msg)
        sig_hex := bytes_to_hex(sig)
        if out_path != "":
            file_write(out_path, sig_hex + "\n")
            put "[OK] Signed " + pos_args[(0)] + " -> " + out_path
        else:
            put sig_hex
        return 0

    if cmd == "verify":
        if list_size(pos_args) < 2 or key_path == "":
            put "Error: verify requires <file> <sig_file> -k <pubfile>"
            return 2
        pk := hex_to_bytes(str_trim(file_read(key_path)))
        sig := hex_to_bytes(str_trim(file_read(pos_args[(1)])))
        mut ok := 0
        msg := cc_read_bytes(pos_args[(0)], ok)
        if ok == 0:
            put "Error: cannot read " + pos_args[(0)]
            return 1
        if ed25519_verify(pk, msg, sig) == 1:
            put "[OK] Signature VALID"
            return 0
        put "[FAIL] Signature INVALID"
        return 1

    if cmd == "encode":
        if list_size(pos_args) == 0:
            put "Error: missing text"
            return 2
        bs := str_to_bytes(pos_args[(0)])
        if fmt == "b64":
            put cc_bytes_to_b64(bs)
        else:
            put bytes_to_hex(bs)
        return 0

    if cmd == "decode":
        if list_size(pos_args) == 0:
            put "Error: missing encoded text"
            return 2
        if fmt == "b64":
            mut ok := 0
            bs := cc_b64_to_bytes(pos_args[(0)], ok)
            if ok == 0:
                put "Error: invalid base64"
                return 1
            put bytes_to_str(bs)
        else:
            bs := hex_to_bytes(pos_args[(0)])
            put bytes_to_str(bs)
        return 0

    if cmd == "rand":
        if nbytes < 1: nbytes = 32
        rb := cc_random_bytes(nbytes)
        if fmt == "b64":
            put cc_bytes_to_b64(rb)
        else:
            put bytes_to_hex(rb)
        return 0

    put "Error: unknown command: " + cmd
    return 2
