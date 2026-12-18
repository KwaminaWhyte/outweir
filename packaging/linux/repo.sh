#!/bin/sh
# Turns the packages in dist/ into signed apt and dnf repositories: plain files for any web server.
#   packaging/linux/repo.sh FOLDER URL KEY
# URL is where FOLDER will be served. KEY is a gpg key ID; gpg signs here, so the key never enters a container.
# The apt index expires after DAYS (90 by default), so an old copy can't be passed off as current. Run this again before then.
set -eu
[ $# = 3 ] || { sed -n 2,5p "$0"; exit 1; }
case "$2" in https://* | http://repo.test) ;; *) echo "the URL must start with https://"; exit 1 ;; esac
url="${2%/}" key="$3" days="${DAYS:-90}"
mkdir -p "$1"
out="$(cd "$1" && pwd)"
cd "$(dirname "$0")/../.."
[ -z "$(ls -A "$out")" ] || [ -e "$out/outweir.asc" ] || { echo "$out has other files in it"; exit 1; }
mkdir -p "$out/deb/pool" "$out/rpm/packages"
find dist -name '*.deb' -exec cp {} "$out/deb/pool/" \;
find dist -name '*.rpm' -exec cp {} "$out/rpm/packages/" \;
docker build -q -t outweir-repo - >/dev/null <<'IMAGE'
FROM debian:13
RUN apt-get update && apt-get install -y --no-install-recommends apt-utils createrepo-c rpm-common && rm -rf /var/lib/apt/lists/*
IMAGE
docker run --rm -i -e DAYS="$days" -v "$out":/repo outweir-repo sh -eu <<'INDEX'
cd /repo/deb
for arch in amd64 arm64; do
  mkdir -p "dists/stable/main/binary-$arch"
  apt-ftparchive --arch "$arch" packages pool >"dists/stable/main/binary-$arch/Packages"
done
rm -f dists/stable/Release dists/stable/InRelease
apt-ftparchive -o APT::FTPArchive::Release::Origin=Outweir -o APT::FTPArchive::Release::Suite=stable \
  -o APT::FTPArchive::Release::Codename=stable -o APT::FTPArchive::Release::Components=main \
  -o "APT::FTPArchive::Release::Architectures=amd64 arm64" \
  release dists/stable >/tmp/Release
# apt-ftparchive silently ignores a Valid-Until setting, so add the line here.
sed -i "/^Date:/a Valid-Until: $(date -Ru -d "$DAYS days" | sed 's/+0000/UTC/')" /tmp/Release
grep -q '^Valid-Until: ' /tmp/Release
mv /tmp/Release dists/stable/Release
createrepo_c --quiet /repo/rpm
INDEX
gpg --batch --yes --local-user "$key" --clearsign -o "$out/deb/dists/stable/InRelease" "$out/deb/dists/stable/Release"
gpg --batch --yes --local-user "$key" --armor --detach-sign -o "$out/rpm/repodata/repomd.xml.asc" "$out/rpm/repodata/repomd.xml"
gpg --batch --yes --armor --export "$key" >"$out/outweir.asc"
cat >"$out/outweir.sources" <<SOURCES
Types: deb
URIs: $url/deb
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/outweir.asc
SOURCES
# The signed index holds every package's hash, so the packages themselves carry no signature.
cat >"$out/outweir.repo" <<REPO
[outweir]
name=Outweir
baseurl=$url/rpm
enabled=1
repo_gpgcheck=1
gpgcheck=0
gpgkey=$url/outweir.asc
REPO
echo "ready: $out, valid for $days days"
