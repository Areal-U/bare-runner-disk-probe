#!/usr/bin/env bash
# Verify an uncredentialled, immutable copy of the Ubuntu snapshot inside its consumer.
set -euo pipefail
export LC_ALL=C
seed=${1:?missing index directory}
mode=${2:?expected verify, amd64 or multiarch}
die() { echo "Invalid fixed Ubuntu indexes: $*" >&2; exit 1; }
[[ $# == 2 && -d $seed && ! -L $seed ]] || die 'invalid seed directory'
case $mode in
    verify) work=$(mktemp -d) ;;
    amd64|multiarch)
        [[ $(id -u) == 0 && $(dpkg --print-architecture) == amd64 ]] || die 'unexpected installer host'
        foreign=$(dpkg --print-foreign-architectures)
        [[ ($mode == amd64 && -z $foreign) || ($mode == multiarch && $foreign == i386) ]] || die 'unexpected architecture configuration'
        work=$(mktemp -d /var/lib/apt/bare-indexes.XXXXXXXX)
        ;;
    *) die 'unknown mode' ;;
esac
live=/var/lib/apt/lists
cleanup() {
    # On error after moving the old generation, restore it even when verification failed after promotion.
    if [[ -d $work/previous ]]; then
        if [[ -d $live ]]; then mv -T -- "$live" "$work/failed"; fi
        mv -T -- "$work/previous" "$live"
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
base=https://snapshot.ubuntu.com/ubuntu/20261112T093000Z
prefix=snapshot.ubuntu.com_ubuntu_20261112T093000Z_dists_
key=/usr/share/keyrings/ubuntu-archive-keyring.gpg
declare -A releases=(
    [jammy]=c14060cd8c6d625874dfcb9523a35a395bf4865c28b6b6a82569ef326fe92dc6
    [jammy-updates]=38779968b85d8159f5cd5330a740c6a3c562a5bea87d5234d76a1eb36804b3e4
    [jammy-security]=4d3cd2b8ace0fd6d4c2a5fa35daaf75d21ec1d42b84d0480d7cf87df3978607f
    [jammy-backports]=2683eb121d3edc9002f411fa8b9de42e3c473e338973819fe7cdc527dea3082a
)
stage=$work/new
mkdir -m 0755 "$stage"
touch "$work/expected-members" "$work/expected-targets"
for suite in jammy jammy-updates jammy-security jammy-backports; do
    release=${prefix}${suite}_InRelease
    printf '%s\n' "$release" >> "$work/expected-members"
    [[ -f $seed/$release && ! -L $seed/$release ]] || die "$release"
    install -m 0644 "$seed/$release" "$stage/$release"
    printf '%s  %s\n' "${releases[$suite]}" "$stage/$release" | sha256sum --check --status || die "$suite release digest"
    rm -f "$work/clear"
    gpgv --keyring "$key" --output "$work/clear" "$stage/$release"
    grep -Fxq -- "Suite: $suite" "$work/clear" && grep -Fxq 'Codename: jammy' "$work/clear" &&
        grep -Fxq 'Origin: Ubuntu' "$work/clear" || die "$suite release metadata"
    awk '/^SHA256:$/ { active=1; next } /^[^ ]/ { active=0 } active && NF==3 {print $3, $1, $2}' "$work/clear" > "$work/sums"
    for component in main restricted universe multiverse; do
        for arch in amd64 i386; do
            target=$component/binary-$arch/Packages
            read -r sum size < <(awk -v key="$target" '$1==key {print $2,$3}' "$work/sums") || die "unsigned index $suite/$target"
            [[ $sum =~ ^[0-9a-f]{64}$ && $size =~ ^[0-9]+$ ]] || die "malformed release entry"
            if [[ $suite == jammy-backports && ( $component == multiverse || $component == restricted ) ]]; then
                [[ $size == 0 && $sum == e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 ]] || die "different empty index"
                continue
            fi
            [[ $size -gt 0 && $size -lt 100000000 ]] || die "unbounded index"
            member=${prefix}${suite}_${component}_binary-${arch}_Packages.lz4
            printf '%s\n' "$member" >> "$work/expected-members"
            [[ -f $seed/$member && ! -L $seed/$member ]] || die "$member"
            install -m 0644 "$seed/$member" "$stage/$member"
            /usr/lib/apt/apt-helper cat-file "$stage/$member" > "$work/plain"
            [[ $(stat -c %s "$work/plain") == "$size" ]] || die "wrong decoded size for $member"
            printf '%s  %s\n' "$sum" "$work/plain" | sha256sum --check --status || die "wrong decoded SHA for $member"
            if [[ $mode == amd64 && $arch == i386 ]]; then
                rm "$stage/$member"
            else
                printf 'Packages|yes|%s/dists/%s/%s|%s/%s\n' "$base" "$suite" "$target" "$live" "$member" >> "$work/expected-targets"
            fi
        done
    done
done
find "$seed" -mindepth 1 -maxdepth 1 -printf '%f\n' | sort > "$work/actual-members"
sort -o "$work/expected-members" "$work/expected-members"
cmp -s "$work/expected-members" "$work/actual-members" || die 'different seed directory entries'
echo 'Verified four Ubuntu signatures and their 28 nonempty and four empty signed Packages indexes'
if [[ $mode == verify ]]; then exit 0; fi

# Accept only the fixed upstream source definitions, including the normally empty components.
[[ -z $(find /etc/apt/sources.list.d -maxdepth 1 \( -name '*.list' -o -name '*.sources' \) -print) ]] || die 'extra package source'
awk -v base="$base/" '
    /^[[:space:]]*(#|$)/ {next}
    $1!="deb" || $2!=base || NF<4 {exit 1}
    {for (i=4;i<=NF;i++) print $3 "/" $i}
' /etc/apt/sources.list | sort > "$work/sources"
for suite in "${!releases[@]}"; do for c in main restricted universe multiverse; do echo "$suite/$c"; done; done | sort > "$work/wanted"
cmp -s "$work/wanted" "$work/sources" || die 'unexpected Ubuntu sources'
# Both installer invocations use fresh single-process containers. Keep a rollback generation until APT accepts it.
[[ -d $live && ! -L $live ]] || die 'invalid live index location'
mv -T -- "$live" "$work/previous"
mv -T -- "$stage" "$live"
apt-get indextargets --format '$(IDENTIFIER)|$(TRUSTED)|$(URI)|$(FILENAME)' 'Identifier: Packages' | sort > "$work/actual-targets"
sort -o "$work/expected-targets" "$work/expected-targets"
cmp -s "$work/expected-targets" "$work/actual-targets" || die 'APT did not accept the exact trusted snapshot targets'
mv -T -- "$work/previous" "$work/committed-old"
echo "APT accepted $(wc -l < "$work/actual-targets") signed $mode Packages targets"
