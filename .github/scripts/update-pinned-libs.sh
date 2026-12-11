#!/usr/bin/env bash
# Looks for newer PCRE2, zlib and OpenSSL releases than the versions pinned in
# resolve-nginx-ref.sh and, for each library that has one, rewrites its
# version and SHA-256 sum there. The sum is the "digest" GitHub shows for the
# release asset; the archive is downloaded, checked against it, and must hold
# the directory the build uses (pcre2-X.Y, zlib-X.Y, openssl-X.Y.Z).
#
# Writes one Markdown list item per update to the file given as the only
# argument ("- PCRE2 10.48 → 10.49 (<release URL>)"), for the pull request
# that update-pinned-libs.yml opens; the file is empty when every pin is
# current. A library that fails a check keeps its pin: the others are still
# updated, and the script exits 1 at the end.
#
# Needs gh (GH_TOKEN in CI), curl, tar and sha256sum.
set -Eeuo pipefail
# The checks for each library handle their own failures (see below). Any other
# failing command stops the script, named in an error annotation.
trap 'echo "::error::update-pinned-libs.sh line ${LINENO}: \"${BASH_COMMAND}\" failed (exit status $?)"' ERR

if [[ "$#" -ne 1 ]]; then
  echo "usage: $0 <changes file>" >&2
  exit 1
fi

changes="$1"
: > "$changes"
pins="$(dirname "$0")/resolve-nginx-ref.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Per pin: the variable prefix in resolve-nginx-ref.sh, the GitHub repository,
# the release tag and archive name before the version, the name shown in the
# pull request, and which releases count as an update:
#   any    every release
#   major  the same major version: a new OpenSSL major needs a check of the
#          nginx releases that support it, as OPENSSL4_MIN_NGINX records
#   minor  the same minor version, for the OpenSSL 3.5 LTS series
pin_list=(
  "PCRE2    PCRE2Project/pcre2 pcre2-   pcre2-   PCRE2   any"
  "ZLIB     madler/zlib        v        zlib-    zlib    any"
  "OPENSSL  openssl/openssl    openssl- openssl- OpenSSL major"
  "OPENSSL3 openssl/openssl    openssl- openssl- OpenSSL minor"
)

# Prints the release tags of repository $1, without drafts and pre-releases.
# Each repository is asked once; returns 1 when the GitHub API fails.
release_tags() {
  local repository="$1"
  local list="$work/${repository//\//_}.tags"
  if [[ ! -f "$list" ]]; then
    if ! gh api --paginate "repos/${repository}/releases?per_page=100" \
         --jq '.[] | select((.draft or .prerelease) | not) | .tag_name' > "$list.part"; then
      rm -f "$list.part"
      return 1
    fi
    mv "$list.part" "$list" || return 1
  fi
  cat "$list"
}

# Sets ${1}_VERSION to $2 and ${1}_SHA256 to $3 in resolve-nginx-ref.sh. One
# sed for both lines: it replaces the file only when it succeeds.
set_pin() {
  local var="$1" version="$2" sha256="$3"
  sed -i -e "s/^${var}_VERSION=\"[0-9.]*\"$/${var}_VERSION=\"${version}\"/" \
         -e "s/^${var}_SHA256=\"[0-9a-f]*\"$/${var}_SHA256=\"${sha256}\"/" "$pins"
}

# Appends line $1 to the change list. It writes a copy and renames it over the
# list, so that a failed or partial write leaves the list as it was.
append_change() {
  cp "$changes" "$changes.part" \
    && printf '%s\n' "$1" >> "$changes.part" \
    && mv "$changes.part" "$changes"
}

failed=0
for entry in "${pin_list[@]}"; do
  read -r var repo tag_prefix archive_prefix name track <<< "$entry"

  # (two lines of one name give two lines here, which the checks reject)
  current=$(sed -n "s/^${var}_VERSION=\"\([0-9.]*\)\"$/\1/p" "$pins")
  current_sha256=$(sed -n "s/^${var}_SHA256=\"\([0-9a-f]*\)\"$/\1/p" "$pins")
  if [[ ! "$current" =~ ^[0-9]+(\.[0-9]+)+$ || ! "$current_sha256" =~ ^[0-9a-f]{64}$ ]]; then
    echo "::error::$pins has no single ${var}_VERSION and ${var}_SHA256 line"
    failed=1
    continue
  fi

  case "$track" in
    any)   series="" ;;
    major) series="${current%%.*}." ;;
    minor) series="${current%.*}." ;;
    *)
      echo "::error::unknown update track \"${track}\" for ${var}"
      failed=1
      continue
      ;;
  esac

  # The checks below report a failure (GitHub API, download, archive) and
  # go on with the next library, instead of stopping the script (set -e).
  if ! tags=$(release_tags "$repo"); then
    echo "::error::could not list the releases of ${repo}"
    failed=1
    continue
  fi
  # versions from tags like pcre2-10.49, v1.4 or openssl-4.1.1 in the series
  latest=$(printf '%s\n' "$tags" \
    | sed -n "s/^${tag_prefix}\([0-9]\{1,\}\(\.[0-9]\{1,\}\)\{1,\}\)$/\1/p" \
    | awk -v s="$series" 's == "" || index($0, s) == 1' \
    | sort -V | tail -n 1)
  if [[ -z "$latest" ]]; then
    echo "::error::no ${name} release of ${repo} matches ${tag_prefix}${series}*"
    failed=1
    continue
  fi
  if [[ "$latest" == "$current" \
        || "$(printf '%s\n' "$current" "$latest" | sort -V | tail -n 1)" == "$current" ]]; then
    echo "${var}: ${current} is the newest ${name} ${series:+${series}x }release"
    continue
  fi

  tag="${tag_prefix}${latest}"
  archive="${archive_prefix}${latest}.tar.gz"
  if ! digest=$(gh api "repos/${repo}/releases/tags/${tag}" \
                 --jq ".assets[] | select(.name == \"${archive}\") | .digest // empty"); then
    echo "::error::could not read release ${tag} of ${repo}"
    failed=1
    continue
  fi
  sha256="${digest#sha256:}"
  if [[ "$digest" != "sha256:${sha256}" || ! "$sha256" =~ ^[0-9a-f]{64}$ ]]; then
    echo "::error::release ${tag} of ${repo} has no ${archive} with a SHA-256 digest"
    failed=1
    continue
  fi

  # the URL fetch-nginx-libs.sh downloads from; GitHub redirects release
  # downloads to its asset host, over HTTPS only
  url="https://github.com/${repo}/releases/download/${tag}/${archive}"
  if ! curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 --retry-all-errors \
       -o "$work/$archive" "$url"; then
    echo "::error::failed to download $url"
    failed=1
    continue
  fi
  if ! echo "${sha256}  $work/$archive" | sha256sum -c --quiet -; then
    echo "::error::$url does not match the digest of its release asset"
    failed=1
    continue
  fi
  if ! top=$(tar -tzf "$work/$archive" | cut -d/ -f1 | sort -u); then
    top="no readable tar.gz"
  fi
  rm -f "$work/$archive" || true  # the EXIT trap removes it otherwise
  if [[ "$top" != "${archive_prefix}${latest}" ]]; then
    echo "::error::$archive does not hold only ${archive_prefix}${latest}/ (found: ${top//$'\n'/ })"
    failed=1
    continue
  fi

  if ! set_pin "$var" "$latest" "$sha256"; then
    echo "::error::could not write ${var} ${latest} to $pins"
    failed=1
    continue
  fi
  # a pin update that is not in the list would be committed without a word
  # in the pull request: restore the pin when the list cannot be written
  if ! append_change "- ${name} ${current} → ${latest} (https://github.com/${repo}/releases/tag/${tag})"; then
    echo "::error::could not write to $changes: ${var} stays ${current}"
    failed=1
    rm -f "$changes.part" || true
    if ! set_pin "$var" "$current" "$current_sha256"; then
      echo "::error::could not restore ${var} ${current} in $pins"
      exit 1
    fi
    continue
  fi
  echo "${var}: ${current} -> ${latest} (SHA-256 ${sha256})"
done

exit "$failed"
