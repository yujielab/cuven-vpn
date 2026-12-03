#!/usr/bin/env bash
# Signs a Cuven Solomon release for DESIGN19 PRIV-4, on the owner's offline computer. Usage:
#
#   sign-release.sh keygen KEY.pem                   # once: a new Ed25519 key (mode 0600) and its pinned form
#   sign-release.sh public KEY.pem                   # the pinned form of KEY.pem's public key, for RELEASE_KEYS
#   sign-release.sh sign DIR VERSION SEQ KEY.pem     # write DIR/SHA256SUMS (with the release header) and its .sig
#
# Before it signs, sign checks that DIR holds what tag VERSION builds, so a release that was tampered with before the
# owner downloaded it is never signed: each cuven-wg-relay-linux-ARCH must equal a reproducible build of the tag
# (repro-relay.sh), cuvenctl must equal the tag's scripts/vps/cuvenctl, and cuven-install.sh the tag's installer with
# its version and repository filled in. Any other file in DIR is refused. Run it in a checkout that has the tag.
# KEY.pem.seq keeps the highest sequence signed with the key; a sequence at or below it is refused.
# "sign --unattested" skips the source check and the sequence record; it is for tests only.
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

# attest_release checks that every file in DIR is what tag VERSION builds.
attest_release() {
    local dir=$1 version=$2 root file arch built repo
    shift 2
    root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
    git -C "$root" rev-parse -q --verify "refs/tags/$version^{commit}" >/dev/null ||
        die "this checkout has no tag $version; fetch it, or the assets cannot be checked against their source"
    local arches=()
    for file in "$@"; do
        case $file in
        cuven-wg-relay-linux-*) arches+=("${file#cuven-wg-relay-linux-}") ;;
        cuvenctl)
            git -C "$root" show "$version:scripts/vps/cuvenctl" | cmp -s - "$dir/cuvenctl" ||
                die "cuvenctl differs from $version:scripts/vps/cuvenctl"
            ;;
        cuven-install.sh)
            repo=$(sed -n "s/^CUVEN_REPO='\([A-Za-z0-9_.-]*\/[A-Za-z0-9_.-]*\)'\$/\1/p" "$dir/cuven-install.sh")
            [[ -n $repo ]] || die "cuven-install.sh names no repository"
            git -C "$root" show "$version:scripts/vps/cuven-install.sh" |
                sed -e "s/@CUVEN_VERSION@/$version/g" -e "s#@CUVEN_REPO@#$repo#g" | cmp -s - "$dir/cuven-install.sh" ||
                die "cuven-install.sh differs from $version:scripts/vps/cuven-install.sh for $repo"
            ;;
        *) die "$file is not a release asset this tool can check against the source" ;;
        esac
    done
    if ((${#arches[@]} > 0)); then
        printf 'sign-release: building the relay of %s twice to compare (a few minutes)\n' "$version" >&2
        while read -r arch built; do
            [[ $(sha256sum <"$dir/cuven-wg-relay-linux-$arch" | cut -d ' ' -f 1) == "$built" ]] ||
                die "cuven-wg-relay-linux-$arch differs from a reproducible build of $version"
        done < <(REPRO_REF="$version" "$root/scripts/release/repro-relay.sh" "${arches[@]}")
    fi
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
    attest=1
    if [[ ${2:-} == --unattested ]]; then
        attest=0
        shift
        printf 'sign-release: --unattested: the assets are NOT checked against the source (tests only)\n' >&2
    fi
    (($# == 5)) || die "usage: sign [--unattested] DIR VERSION SEQ KEY.pem"
    dir=$2 version=$3 seq=$4 key=$5
    [[ -d $dir ]] || die "$dir is not a directory"
    [[ $version =~ ^[A-Za-z0-9._+-]{1,64}$ ]] || die "invalid version $version"
    [[ $seq =~ ^[1-9][0-9]{0,8}$ ]] || die "the sequence must be a positive integer below 10^9"
    files=()
    while IFS= read -r -d '' file; do
        files+=("${file#./}")
    done < <(cd "$dir" && find . -maxdepth 1 -type f ! -name 'SHA256SUMS*' -print0 | sort -z)
    ((${#files[@]} > 0)) || die "$dir holds no release files"
    if ((attest)); then
        high=0
        [[ ! -f $key.seq ]] || high=$(<"$key.seq")
        [[ $high =~ ^[0-9]+$ ]] || die "$key.seq is not a number"
        ((seq > high)) || die "sequence $seq is not above $high, the highest signed with this key ($key.seq)"
        attest_release "$dir" "$version" "${files[@]}"
    fi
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
    ((!attest)) || printf '%s\n' "$seq" >"$key.seq"
    printf 'signed %s files of %s with sequence %s by key %s\n' "${#files[@]}" "$version" "$seq" "$(public "$key")"
    ;;
*) die "usage: sign-release.sh keygen KEY.pem | public KEY.pem | sign DIR VERSION SEQ KEY.pem" ;;
esac
