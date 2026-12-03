#!/usr/bin/env bash
# Signs a Cuven Solomon release for DESIGN19 PRIV-4, on the owner's offline computer. Usage:
#
#   sign-release.sh keygen KEY.pem                   # once: a new Ed25519 key (mode 0600) and its pinned form
#   sign-release.sh public KEY.pem                   # the pinned form of KEY.pem's public key, for RELEASE_KEYS
#   sign-release.sh sign DIR VERSION SEQ KEY.pem     # write DIR/SHA256SUMS (with the release header) and its .sig
#
# DIR holds the release assets as published (cuven-wg-relay-linux-*, cuvenctl, cuven-install.sh, ...). sign
# rewrites SHA256SUMS over every file in DIR except SHA256SUMS*, with the header
# "# cuven-release v1 seq=SEQ version=VERSION" as its first line, signs it and verifies the signature before it
# exits. Upload SHA256SUMS and SHA256SUMS.sig to the release, replacing the unsigned SHA256SUMS. SEQ must be above
# every sequence signed before (the installer refuses a rollback). The private key never leaves this computer and
# is never committed; the installer pins only the public form (cuven-install.sh and cuvenctl, RELEASE_KEYS).
# Needs OpenSSL 3.
set -euo pipefail

die() {
    printf 'sign-release: %s\n' "$*" >&2
    exit 1
}

# public prints the raw 32-byte public key of a private key file, in standard base64.
public() {
    openssl pkey -in "$1" -pubout -outform DER 2>/dev/null | tail -c 32 | base64 | tr -d '\n'
    printf '\n'
}

command -v openssl >/dev/null || die "openssl is missing"
case ${1:-} in
keygen)
    (($# == 2)) || die "usage: keygen KEY.pem"
    [[ ! -e $2 ]] || die "$2 exists; refusing to overwrite a key"
    (umask 077 && openssl genpkey -algorithm ed25519 -out "$2")
    printf 'pinned form (RELEASE_KEYS): %s\n' "$(public "$2")"
    ;;
public)
    (($# == 2)) || die "usage: public KEY.pem"
    public "$2"
    ;;
sign)
    (($# == 5)) || die "usage: sign DIR VERSION SEQ KEY.pem"
    dir=$2 version=$3 seq=$4 key=$5
    [[ -d $dir ]] || die "$dir is not a directory"
    [[ $version =~ ^[A-Za-z0-9._+-]{1,64}$ ]] || die "invalid version $version"
    [[ $seq =~ ^[1-9][0-9]{0,8}$ ]] || die "the sequence must be a positive integer below 10^9"
    files=()
    while IFS= read -r -d '' file; do
        files+=("${file#./}")
    done < <(cd "$dir" && find . -maxdepth 1 -type f ! -name 'SHA256SUMS*' -print0 | sort -z)
    ((${#files[@]} > 0)) || die "$dir holds no release files"
    {
        printf '# cuven-release v1 seq=%s version=%s\n' "$seq" "$version"
        (cd "$dir" && sha256sum -- "${files[@]}")
    } >"$dir/SHA256SUMS"
    signature=$(mktemp)
    trap 'rm -f "$signature" "$signature.pub"' EXIT
    openssl pkeyutl -sign -inkey "$key" -rawin -in "$dir/SHA256SUMS" -out "$signature"
    base64 <"$signature" | tr -d '\n' >"$dir/SHA256SUMS.sig"
    printf '\n' >>"$dir/SHA256SUMS.sig"
    # Check with the public key alone, as the installer will.
    openssl pkey -in "$key" -pubout -out "$signature.pub" 2>/dev/null
    base64 -d <"$dir/SHA256SUMS.sig" >"$signature"
    openssl pkeyutl -verify -pubin -inkey "$signature.pub" -rawin -in "$dir/SHA256SUMS" -sigfile "$signature" >/dev/null ||
        die "the new signature does not verify"
    rm -f "$signature.pub"
    printf 'signed %s files of %s with sequence %s by key %s\n' "${#files[@]}" "$version" "$seq" "$(public "$key")"
    ;;
*) die "usage: sign-release.sh keygen KEY.pem | public KEY.pem | sign DIR VERSION SEQ KEY.pem" ;;
esac
