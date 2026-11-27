#!/usr/bin/env bash
# Laboratory Work No. 5 - Public Key Infrastructure (PKI) and digital signatures
# A small internal PKI built on the OpenSSL command line tool.
#
# Usage:
#   ./pki.sh init                      create the root CA (RSA 4096, self-signed, 3650 days)
#   ./pki.sh issue  <user> [email]     issue a private key (RSA 2048) and a certificate (365 days)
#   ./pki.sh revoke <user> [reason]    revoke the certificate of a user and publish a new CRL
#   ./pki.sh sign   <user> <file>      sign a file with the private key of a user (SHA-256)
#   ./pki.sh verify <user> <file>      check the certificate of a user and the signature of a file
#   ./pki.sh list                      list every certificate issued by the CA and its status
#   ./pki.sh info   <user|ca>          show a certificate in readable form
#
# The pass phrase that protects the CA private key is read from the CA_PASS
# environment variable; if it is not set, the script asks for it.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
CNF="$ROOT/openssl.cnf"
CA_DIR="$ROOT/ca"
USERS_DIR="$ROOT/users"
CA_KEY="$CA_DIR/private/ca.key"
CA_CRT="$CA_DIR/certs/ca.crt"
CA_CRL="$CA_DIR/crl/ca.crl"

CA_KEY_BITS=4096
CA_DAYS=3650
USER_KEY_BITS=2048
USER_DAYS=365

cd "$ROOT"

say()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[OK]\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31m[ERROR]\033[0m %s\n' "$*" >&2; exit 1; }

need_ca() { [[ -f "$CA_CRT" ]] || fail "The CA does not exist yet. Run: ./pki.sh init"; }

valid_name() {
    [[ "${1:-}" =~ ^[A-Za-z0-9_-]{1,32}$ ]] || fail "Invalid user name '${1:-}'. Use 1-32 letters, digits, '-' or '_'."
}

ca_pass() {
    if [[ -z "${CA_PASS:-}" ]]; then
        read -r -s -p "CA pass phrase: " CA_PASS; echo
    fi
    [[ ${#CA_PASS} -ge 8 ]] || fail "The CA pass phrase must have at least 8 characters."
    export CA_PASS
}

gen_crl() {
    openssl ca -config "$CNF" -gencrl -passin env:CA_PASS -out "$CA_CRL" 2>/dev/null
}

cmd_init() {
    [[ -f "$CA_CRT" ]] && fail "The CA already exists ($CA_CRT)."
    ca_pass
    say "Creating the CA folder structure"
    mkdir -p "$CA_DIR"/{certs,crl,newcerts,private} "$USERS_DIR"
    chmod 700 "$CA_DIR/private"
    : > "$CA_DIR/index.txt"
    echo 1000 > "$CA_DIR/serial"
    echo 1000 > "$CA_DIR/crlnumber"

    say "Generating the root private key (RSA $CA_KEY_BITS bits, encrypted with AES-256)"
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:$CA_KEY_BITS \
        -aes-256-cbc -pass env:CA_PASS -out "$CA_KEY" 2>/dev/null
    chmod 400 "$CA_KEY"

    say "Creating the self-signed CA certificate (valid $CA_DAYS days)"
    openssl req -config "$CNF" -new -x509 -key "$CA_KEY" -passin env:CA_PASS \
        -subj "/C=MD/O=FAF UTM/CN=FAF UTM Root CA" \
        -days $CA_DAYS -sha256 -extensions v3_ca -out "$CA_CRT"

    say "Publishing an empty certificate revocation list (CRL)"
    gen_crl
    ok "Root CA ready: $CA_CRT"
    openssl x509 -in "$CA_CRT" -noout -subject -issuer -dates
}

cmd_issue() {
    need_ca
    local user="${1:-}" email="${2:-}"
    valid_name "$user"
    local dir="$USERS_DIR/$user"
    [[ -f "$dir/$user.crt" ]] && fail "User '$user' already has a certificate. Revoke it first."
    ca_pass
    mkdir -p "$dir"

    say "Generating the private key of '$user' (RSA $USER_KEY_BITS bits)"
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:$USER_KEY_BITS -out "$dir/$user.key" 2>/dev/null
    chmod 400 "$dir/$user.key"

    say "Creating the certificate signing request (CSR)"
    local subj="/C=MD/O=FAF UTM/CN=$user"
    [[ -n "$email" ]] && subj="$subj/emailAddress=$email"
    openssl req -config "$CNF" -new -key "$dir/$user.key" -subj "$subj" -out "$dir/$user.csr"

    say "The CA signs the request (certificate valid $USER_DAYS days)"
    openssl ca -config "$CNF" -batch -passin env:CA_PASS -extensions usr_cert \
        -days $USER_DAYS -notext -in "$dir/$user.csr" -out "$dir/$user.crt" 2>/dev/null
    openssl x509 -in "$dir/$user.crt" -pubkey -noout > "$dir/$user.pub"

    ok "Certificate issued for '$user'"
    openssl x509 -in "$dir/$user.crt" -noout -serial -subject -dates
}

cmd_revoke() {
    need_ca
    local user="${1:-}" reason="${2:-keyCompromise}"
    valid_name "$user"
    local crt="$USERS_DIR/$user/$user.crt"
    [[ -f "$crt" ]] || fail "User '$user' has no certificate."
    case "$reason" in
        unspecified|keyCompromise|affiliationChanged|superseded|cessationOfOperation|certificateHold) ;;
        *) fail "Unknown reason '$reason'." ;;
    esac
    ca_pass
    say "Revoking the certificate of '$user' (reason: $reason)"
    openssl ca -config "$CNF" -passin env:CA_PASS -revoke "$crt" -crl_reason "$reason" 2>/dev/null
    say "Publishing the new CRL"
    gen_crl
    # keep the revoked files apart, so that the user can receive a new key later
    local stamp; stamp=$(date +%Y%m%d%H%M%S)
    mv "$USERS_DIR/$user" "$USERS_DIR/.revoked-$user-$stamp"
    ok "Certificate of '$user' revoked; its key can no longer be used for signing"
    openssl crl -in "$CA_CRL" -noout -text | sed -n '/Revoked Certificates/,$p' | grep -E 'Serial|Revocation Date|Reason|Key Compromise|Superseded|Unspecified|Cessation|Affiliation' || true
}

check_cert() {   # $1 = certificate; succeeds only if it is signed by the CA, in its validity period and not revoked
    openssl verify -CAfile "$CA_CRT" -crl_check -CRLfile "$CA_CRL" "$1"
}

cmd_sign() {
    need_ca
    local user="${1:-}" file="${2:-}"
    valid_name "$user"
    [[ -f "$file" ]] || fail "File '$file' not found."
    local dir="$USERS_DIR/$user"
    [[ -f "$dir/$user.key" ]] || fail "User '$user' has no valid key (never issued or revoked)."
    say "Checking that the certificate of '$user' is still valid"
    check_cert "$dir/$user.crt" >/dev/null || fail "The certificate of '$user' is not valid; signing refused."
    say "Signing '$file' with the private key of '$user' (RSA + SHA-256)"
    openssl dgst -sha256 -sign "$dir/$user.key" -out "$file.$user.sig" "$file"
    ok "Signature written to $file.$user.sig"
    printf 'SHA-256 of the file: '; openssl dgst -sha256 -r "$file" | cut -d' ' -f1
}

cmd_verify() {
    need_ca
    local user="${1:-}" file="${2:-}"
    valid_name "$user"
    [[ -f "$file" ]] || fail "File '$file' not found."
    local sig="$file.$user.sig"
    [[ -f "$sig" ]] || fail "Signature '$sig' not found."
    local crt="$USERS_DIR/$user/$user.crt"
    if [[ ! -f "$crt" ]]; then
        crt=$(ls -d "$USERS_DIR"/.revoked-"$user"-*/"$user".crt 2>/dev/null | tail -1 || true)
        [[ -n "$crt" ]] || fail "No certificate found for '$user'."
    fi
    say "Step 1: is the certificate of '$user' issued by our CA and not revoked?"
    if ! check_cert "$crt"; then
        fail "Certificate check failed: the signature of '$user' cannot be trusted."
    fi
    say "Step 2: does the signature match the file?"
    openssl x509 -in "$crt" -pubkey -noout > "$crt.pub.tmp"
    if openssl dgst -sha256 -verify "$crt.pub.tmp" -signature "$sig" "$file"; then
        rm -f "$crt.pub.tmp"; ok "The file was signed by '$user' and has not been changed."
    else
        rm -f "$crt.pub.tmp"; fail "Signature check failed: the file was changed or signed by someone else."
    fi
}

cmd_list() {
    need_ca
    printf '%-8s %-8s %-15s %s\n' STATUS SERIAL EXPIRES SUBJECT
    awk -F'\t' '{ st = ($1=="V") ? "valid" : ($1=="R") ? "revoked" : "expired";
                   printf "%-8s %-8s %-15s %s\n", st, $4, $2, $6 }' "$CA_DIR/index.txt"
}

cmd_info() {
    need_ca
    local who="${1:-}"
    if [[ "$who" == ca ]]; then
        openssl x509 -in "$CA_CRT" -noout -text
    else
        valid_name "$who"
        [[ -f "$USERS_DIR/$who/$who.crt" ]] || fail "User '$who' has no valid certificate."
        openssl x509 -in "$USERS_DIR/$who/$who.crt" -noout -text
    fi
}

case "${1:-}" in
    init)   cmd_init ;;
    issue)  shift; cmd_issue "$@" ;;
    revoke) shift; cmd_revoke "$@" ;;
    sign)   shift; cmd_sign "$@" ;;
    verify) shift; cmd_verify "$@" ;;
    list)   cmd_list ;;
    info)   shift; cmd_info "$@" ;;
    *)      sed -n '4,12p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;;
esac
