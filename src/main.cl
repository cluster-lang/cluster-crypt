// CLI Entry Point for cluster-crypt (Zero-Dependency Pure-Cluster Crypto Tool).

import std.sysutil
import std.strings
import std.crypto
import src.crypt_util

fn print_usage():
    put "cluster-crypt 1.0.0 - Zero-Dependency Pure-Cluster Cryptography CLI"
    put ""
    put "USAGE:"
    put "  cluster-crypt hash <file...> [--algo sha256|sha3|blake3|sha1] [--json]"
    put "  cluster-crypt check <checksums_file> [--algo sha256|sha3|blake3]"
    put "  cluster-crypt encrypt <in> -o <out.ccrypt> -p <password> [--cipher chacha20|aes]"
    put "  cluster-crypt decrypt <in.ccrypt> -o <out> -p <password>"
    put "  cluster-crypt hmac <file> -p <secret>"
    put "  cluster-crypt keygen -o <key_prefix>          (writes <prefix>.key & <prefix>.pub)"
    put "  cluster-crypt sign <file> -k <prefix.key> -o <file.sig>"
    put "  cluster-crypt verify <file> <file.sig> -k <prefix.pub>"
    put "  cluster-crypt encode <text> [--hex|--b64]"
    put "  cluster-crypt decode <text> [--hex|--b64]"
    put "  cluster-crypt rand [--bytes N] [--hex|--b64]"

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
    mut out_path := ""
    mut key_path := ""
    mut fmt := "hex"
    mut nbytes := 32
    mut json_out := 0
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
        elif a == "--b64" or a == "--base64":
            fmt = "b64"
        elif a == "--hex":
            fmt = "hex"
        elif a == "--json":
            json_out = 1
        else:
            list_push(pos_args, a)
        i = i + 1

    if cmd == "hash":
        if list_size(pos_args) == 0:
            put "Error: missing input file(s)"
            return 2
        mut f := 0
        while f < list_size(pos_args):
            p := pos_args[(f)]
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
            put "Error: encrypt requires <file> and -p <password>"
            return 2
        in_p := pos_args[(0)]
        dst := if out_path != "": out_path else: in_p + ".ccrypt"
        mut ok := 0
        pt := cc_read_bytes(in_p, ok)
        if ok == 0:
            put "Error: cannot read " + in_p
            return 1
        enc := cc_encrypt_bytes(pt, pass, cipher)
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
        pk := ed25519_pk_from_seed(seed)
        file_write(pref + ".key", bytes_to_hex(seed) + "\n")
        file_write(pref + ".pub", bytes_to_hex(pk) + "\n")
        put "[OK] Generated Ed25519 keypair: " + pref + ".key & " + pref + ".pub"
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
