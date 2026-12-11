#!/usr/bin/env bash
# Checks scripts/apt-repo.sh's retention: the pool keeps the newest APT_KEEP versions of
# each package and architecture in Debian version order, a run without .deb files only
# prunes and re-signs (release.yml's apt_reindex), and the index lists only what is kept.
#
#   scripts/test-apt-repo.sh
#
# Uses tiny dummy packages and a throwaway GnuPG key; touches nothing outside a temp dir.
# Needs dpkg-dev (dpkg-deb), apt-utils (apt-ftparchive) and gnupg.
set -euo pipefail

apt_repo="$(cd "$(dirname "$0")" && pwd)/apt-repo.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
gpg --batch --quiet --passphrase '' --quick-gen-key 'apt-repo test <test@example.invalid>' ed25519 sign never

# mkdeb <package> <version> <arch>: a dummy .deb in $work/debs
mkdeb() {
	local dir="$work/build/$1_$2_$3"
	mkdir -p "$dir/DEBIAN" "$work/debs"
	printf 'Package: %s\nVersion: %s\nArchitecture: %s\nMaintainer: test <test@example.invalid>\nDescription: dummy\n' \
		"$1" "$2" "$3" > "$dir/DEBIAN/control"
	dpkg-deb --build --root-owner-group "$dir" "$work/debs/$1_$2_$3.deb" > /dev/null
	echo "$work/debs/$1_$2_$3.deb"
}

fail() {
	echo "FAIL: $*" >&2
	exit 1
}

# pool <package> <arch>: the kept versions, one line, in sort -V order
pool() {
	find "$work/repo/pool" -name "$1_*_$2.deb" | sed "s|.*/$1_\(.*\)_$2\.deb|\1|" | sort -V | tr '\n' ' '
}

# index <arch>: the package and version pairs in Packages, one line
index() {
	awk '/^Package:/ { p = $2 } /^Version:/ { print p "=" $2 }' "$work/repo/dists/stable/main/binary-$1/Packages" | sort -V | tr '\n' ' '
}

# 0.4.10 sorts after 0.4.9 and 0.5.0~rc1 before 0.5.0 only in Debian's order
api_amd64=(0.3.9-1 0.3.10-1 0.4.2-1 0.4.9-1 0.4.10-1 0.4.17-1 0.5.0~rc1-1 0.5.0-1)
api_arm64=(0.4.17-1 0.5.0-1)
ui_all=(0.4.1-1 0.4.9-1 0.4.10-1 0.4.11-1 0.4.16-1 0.4.17-1)
debs=()
for v in "${api_amd64[@]}"; do debs+=("$(mkdeb rproxy-api "$v" amd64)"); done
for v in "${api_arm64[@]}"; do debs+=("$(mkdeb rproxy-api "$v" arm64)"); done
for v in "${ui_all[@]}"; do debs+=("$(mkdeb rproxy-ui "$v" all)"); done

# the existing pool (older versions already published), then one release on top
"$apt_repo" "$work/repo" "${debs[@]:1}" > /dev/null
"$apt_repo" "$work/repo" "${debs[0]}" > "$work/out" 2>&1
grep -q '::warning::.*rproxy-api_0.3.9-1_amd64.deb was not kept' "$work/out" || fail "no warning for an added .deb older than the kept ones"

want_amd64='0.4.9-1 0.4.10-1 0.4.17-1 0.5.0~rc1-1 0.5.0-1 '
want_arm64='0.4.17-1 0.5.0-1 '
want_ui='0.4.9-1 0.4.10-1 0.4.11-1 0.4.16-1 0.4.17-1 '
[ "$(pool rproxy-api amd64)" = "$want_amd64" ] || fail "rproxy-api amd64 kept: $(pool rproxy-api amd64)"
[ "$(pool rproxy-api arm64)" = "$want_arm64" ] || fail "rproxy-api arm64 kept: $(pool rproxy-api arm64)"
[ "$(pool rproxy-ui all)" = "$want_ui" ] || fail "rproxy-ui kept: $(pool rproxy-ui all)"

# the index lists exactly the kept files (rproxy-ui, Architecture: all, in every binary-<arch>)
for arch in amd64 arm64 armhf; do
	case $arch in
	amd64) api=$want_amd64 ;;
	arm64) api=$want_arm64 ;;
	*) api= ;;
	esac
	want=$({
		for v in $api; do echo "rproxy-api=$v"; done
		for v in $want_ui; do echo "rproxy-ui=$v"; done
	} | sort -V | tr '\n' ' ')
	[ "$(index "$arch")" = "$want" ] || fail "binary-$arch/Packages: $(index "$arch") (want $want)"
done
gpg --batch --quiet --verify "$work/repo/dists/stable/InRelease" 2> /dev/null || fail "InRelease does not verify"
gpg --batch --quiet --verify "$work/repo/dists/stable/Release.gpg" "$work/repo/dists/stable/Release" 2> /dev/null ||
	fail "Release.gpg does not verify"

# reindex only (no .deb): idempotent, nothing more removed, still signed
before=$(find "$work/repo/pool" -name '*.deb' | sort)
"$apt_repo" "$work/repo" > /dev/null
[ "$(find "$work/repo/pool" -name '*.deb' | sort)" = "$before" ] || fail "a reindex changed the pool"
gpg --batch --quiet --verify "$work/repo/dists/stable/InRelease" 2> /dev/null || fail "InRelease does not verify after a reindex"

# a smaller APT_KEEP prunes on a reindex
APT_KEEP=1 "$apt_repo" "$work/repo" > /dev/null
[ "$(pool rproxy-api amd64)" = '0.5.0-1 ' ] || fail "APT_KEEP=1 kept: $(pool rproxy-api amd64)"
[ "$(pool rproxy-ui all)" = '0.4.17-1 ' ] || fail "APT_KEEP=1 kept: $(pool rproxy-ui all)"
if APT_KEEP=0 "$apt_repo" "$work/repo" > /dev/null 2>&1; then fail "APT_KEEP=0 was accepted"; fi

echo "apt-repo.sh retention: ok"
