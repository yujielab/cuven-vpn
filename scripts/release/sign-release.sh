#!/usr/bin/env bash
# Signs a Cuven Solomon release for DESIGN19 PRIV-4, on the owner's offline computer. Usage:
#
#   sign-release.sh keygen NAME-release-key.pem      # once: a new Ed25519 key (mode 0600) and its pinned form
#   sign-release.sh public KEY.pem                   # the pinned form of KEY.pem's public key, for RELEASE_KEYS
#   sign-release.sh sign [--seq-file FILE] [--first-release] DIR VERSION SEQ KEY.pem
#                                                    # write DIR/SHA256SUMS (with the release header) and its .sig
#
# Before it signs, sign checks that DIR holds what tag VERSION builds, so a release that was tampered with before the
# owner downloaded it is never signed: each cuven-wg-relay-linux-ARCH must equal a reproducible build of the tag
# (repro-relay.sh), cuvenctl must equal the tag's scripts/vps/cuvenctl, and cuven-install.sh the tag's installer with
# its version and repository filled in. Any other file in DIR is refused. Run it in a checkout that has the tag.
# The relay build needs the Go release named by core/go.mod's "go" line installed on this computer (for example
# go1.26.11): the build never downloads a toolchain, so the signing computer can stay offline.
#
# The sequence file (default: release.seq next to KEY.pem; --seq-file names another) keeps the highest sequence
# signed for the release line, whichever key signed it, and a sequence at or below it is refused. Keep the current
# and the next key in the same directory, or pass the same --seq-file for both, so a key rotation does not restart
# the count at a sequence that servers would refuse as a rollback. keygen creates release.seq with 0 next to a new
# key when there is none; sign refuses a missing sequence file (a typo, or keys moved without it) unless
# --first-release says this is the first release of the line, and prints the file and its value before signing.
#
# "sign --unattested" skips the source check, for tests only: it needs CUVEN_SIGN_TEST_ONLY=1, refuses a key pinned
# in this checkout's RELEASE_KEYS, and writes the header "... unattested", which the installer and cuvenctl refuse.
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

# pinned_keys prints the keys pinned in this checkout's installer and cuvenctl, one per line.
pinned_keys() {
    local root
    root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
    sed -n 's/^RELEASE_KEYS=(\(.*\))$/\1/p' "$root/scripts/vps/cuven-install.sh" "$root/scripts/vps/cuvenctl" | tr ' ' '\n'
}

command -v openssl >/dev/null || die "openssl is missing"
case ${1:-} in
keygen)
    (($# == 2)) || die "usage: keygen NAME-release-key.pem"
    # .gitignore excludes this name, so the key cannot be committed by accident.
    [[ $2 == *release-key.pem ]] || die "name the key file NAME-release-key.pem (for example release-1-release-key.pem)"
    [[ ! -e $2 ]] || die "$2 exists; refusing to overwrite a key"
    (umask 077 && openssl genpkey -algorithm ed25519 -out "$2")
    seq_file=$(dirname -- "$2")/release.seq
    [[ -e $seq_file ]] || printf '0\n' >"$seq_file"
    printf 'sequence record: %s (%s)\n' "$seq_file" "$(<"$seq_file")"
    printf 'pinned form (RELEASE_KEYS): %s\n' "$(public "$2")"
    ;;
public)
    (($# == 2)) || die "usage: public KEY.pem"
    public "$2"
    ;;
sign)
    shift
    attest=1 seq_file='' first=0
    while (($# > 0)); do
        case $1 in
        --unattested) attest=0 ;;
        --first-release) first=1 ;;
        --seq-file)
            (($# > 1)) || die "--seq-file needs a FILE"
            seq_file=$2
            shift
            ;;
        *) break ;;
        esac
        shift
    done
    (($# == 4)) || die "usage: sign [--seq-file FILE] [--first-release] DIR VERSION SEQ KEY.pem"
    dir=$1 version=$2 seq=$3 key=$4
    [[ -n $seq_file ]] || seq_file=$(dirname -- "$key")/release.seq
    if ((!attest)); then
        [[ ${CUVEN_SIGN_TEST_ONLY:-} == 1 ]] || die "--unattested is for tests only (CUVEN_SIGN_TEST_ONLY=1)"
        pub=$(public "$key")
        [[ -n $pub ]] || die "cannot read $key"
        ! pinned_keys | grep -qxF -- "$pub" || die "--unattested refuses a key pinned in RELEASE_KEYS"
        printf 'sign-release: --unattested: the assets are NOT checked against the source (tests only)\n' >&2
    fi
    [[ -d $dir ]] || die "$dir is not a directory"
    [[ $version =~ ^[A-Za-z0-9._+-]{1,64}$ ]] || die "invalid version $version"
    [[ $seq =~ ^[1-9][0-9]{0,8}$ ]] || die "the sequence must be a positive integer below 10^9"
    files=()
    while IFS= read -r -d '' file; do
        files+=("${file#./}")
    done < <(cd "$dir" && find . -maxdepth 1 -type f ! -name 'SHA256SUMS*' -print0 | sort -z)
    ((${#files[@]} > 0)) || die "$dir holds no release files"
    high=0
    if [[ -f $seq_file ]]; then
        high=$(<"$seq_file")
    elif ((!first)); then
        die "no sequence record at $seq_file; pass --seq-file with the release line's record, or --first-release for the first release of this line"
    fi
    [[ $high =~ ^[0-9]+$ ]] || die "$seq_file is not a number"
    printf 'sign-release: sequence record %s: %s; signing sequence %s\n' "$seq_file" "$high" "$seq" >&2
    ((seq > high)) || die "sequence $seq is not above $high, the highest signed for this release line ($seq_file)"
    ((!attest)) || attest_release "$dir" "$version" "${files[@]}"
    marker=''
    ((attest)) || marker=' unattested'
    {
        printf '# cuven-release v1 seq=%s version=%s%s\n' "$seq" "$version" "$marker"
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
    printf '%s\n' "$seq" >"$seq_file"
    printf 'signed %s files of %s with sequence %s by key %s\n' "${#files[@]}" "$version" "$seq" "$(public "$key")"
    ;;
*) die "usage: sign-release.sh keygen NAME-release-key.pem | public KEY.pem | sign [--seq-file FILE] [--first-release] DIR VERSION SEQ KEY.pem" ;;
esac
