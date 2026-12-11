#!/usr/bin/env bash
# Adds .deb files to a flat-pool apt repository, keeps only the newest versions of
# each package and architecture, and re-signs its index.
#
#   scripts/apt-repo.sh <repo-dir> [<file.deb>...]
#
# Without .deb files it only prunes and re-signs (release.yml's apt_reindex).
#
# Layout (served as-is by GitHub Pages from the gh-pages branch):
#   pool/main/r/<package>/*.deb   (rproxy-api, rproxy-ui)
#   dists/stable/main/binary-<arch>/Packages{,.gz}
#   dists/stable/{Release,Release.gpg,InRelease}
#   rproxy-archive-keyring.gpg   (binary public key for signed-by=)
#
# Retention (owner's decision): the pool keeps the newest APT_KEEP (default 5) versions
# of each package and architecture, in Debian version order (dpkg --compare-versions);
# older ones stay on the GitHub Releases. GitHub Pages refuses a site over 1 GB.
#
# Signs with the default secret key in the GnuPG keyring, or APT_GPG_KEY_ID.
# Needs dpkg-dev (dpkg-deb), apt-utils (apt-ftparchive) and gnupg.
set -euo pipefail

if [ $# -lt 1 ]; then
	echo "usage: $0 <repo-dir> [<file.deb>...]" >&2
	exit 2
fi
repo=$1
shift
keep=${APT_KEEP:-5}
case $keep in
'' | *[!0-9]* | 0)
	echo "APT_KEEP must be a positive integer (got '$keep')" >&2
	exit 2
	;;
esac

SUITE=stable
COMPONENT=main
ARCHES="amd64 arm64 armhf"
pool="$repo/pool/$COMPONENT/r"
key=(${APT_GPG_KEY_ID:+--local-user "$APT_GPG_KEY_ID"})

mkdir -p "$pool"
added=()
for deb in "$@"; do
	name=$(dpkg-deb --field "$deb" Package)
	version=$(dpkg-deb --field "$deb" Version)
	arch=$(dpkg-deb --field "$deb" Architecture)
	mkdir -p "$pool/$name"
	dest="$pool/$name/${name}_${version}_${arch}.deb"
	# a published version must never change under the same name (apt caches it by hash)
	if [ -e "$dest" ] && ! cmp -s "$deb" "$dest"; then
		echo "$dest already exists with different contents; bump the version" >&2
		exit 1
	fi
	cp "$deb" "$dest"
	added+=("$dest")
done

# keep the newest $keep versions of each package and architecture
declare -A groups=()
while IFS= read -r -d '' deb; do
	# shellcheck disable=SC2016 # dpkg-deb's fields, not the shell's
	read -r name version arch < <(dpkg-deb --show --showformat='${Package} ${Version} ${Architecture}\n' "$deb")
	groups["$name $arch"]+="$version $deb"$'\n'
done < <(find "$pool" -name '*.deb' -print0)
for group in "${!groups[@]}"; do
	sorted=()
	# insertion sort, newest first, by dpkg's order (sort -V gets the input nearly in order)
	while read -r version deb; do
		i=${#sorted[@]}
		while [ "$i" -gt 0 ] && dpkg --compare-versions "${sorted[i - 1]%% *}" lt "$version"; do
			sorted[i]=${sorted[i - 1]}
			i=$((i - 1))
		done
		sorted[i]="$version $deb"
	done < <(printf '%s' "${groups[$group]}" | sort -rV)
	for entry in "${sorted[@]:keep}"; do
		echo "pruned ${entry#* } ($group: older than the newest $keep)"
		rm -f -- "${entry#* }"
	done
done
for dest in "${added[@]}"; do
	if [ ! -e "$dest" ]; then
		echo "::warning::$dest was not kept: it is older than the newest $keep versions in the repository"
	fi
done
find "$pool" -mindepth 1 -type d -empty -delete

cd "$repo"
for arch in $ARCHES; do
	dir="dists/$SUITE/$COMPONENT/binary-$arch"
	mkdir -p "$dir"
	apt-ftparchive --arch "$arch" packages "pool/$COMPONENT" > "$dir/Packages"
	gzip -9nkf "$dir/Packages"
done

# the old index must not end up hashed into the new one
rm -f "dists/$SUITE/Release" "dists/$SUITE/InRelease" "dists/$SUITE/Release.gpg"
release=$(mktemp)
apt-ftparchive \
	-o APT::FTPArchive::Release::Origin=rproxy-api \
	-o APT::FTPArchive::Release::Label=rproxy-api \
	-o APT::FTPArchive::Release::Suite=$SUITE \
	-o APT::FTPArchive::Release::Codename=$SUITE \
	-o "APT::FTPArchive::Release::Architectures=$ARCHES" \
	-o APT::FTPArchive::Release::Components=$COMPONENT \
	release "dists/$SUITE" > "$release"
mv "$release" "dists/$SUITE/Release"
chmod 644 "dists/$SUITE/Release"

gpg --batch --yes "${key[@]}" --clearsign --digest-algo SHA512 -o "dists/$SUITE/InRelease" "dists/$SUITE/Release"
gpg --batch --yes "${key[@]}" --armor --detach-sign --digest-algo SHA512 -o "dists/$SUITE/Release.gpg" "dists/$SUITE/Release"
gpg --batch --yes --export ${APT_GPG_KEY_ID:+"$APT_GPG_KEY_ID"} > rproxy-archive-keyring.gpg
# GitHub Pages must serve the files as they are (no Jekyll)
touch .nojekyll

echo "$(pwd): $(find pool -name '*.deb' | wc -l) package(s)"
