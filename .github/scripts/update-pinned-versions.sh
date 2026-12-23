#!/usr/bin/env bash
# Looks for newer releases of the pinned libraries and tools, and rewrites
# each pin that has one:
#  * PCRE2, zlib and OpenSSL in resolve-nginx-ref.sh: the sources that nginx
#    is built with on Windows and in the pinned Linux job of test.yml
#  * Git for Windows, Strawberry Perl, MSYS2 and the prebuilt libModSecurity
#    package in win32/docker/Dockerfile, for the Windows Docker image.
#    win32/README.md links the same Git and Perl installers: its links are
#    rewritten too
#  * Conan in win32/README.md: the installer link, whose version
#    win32-readme.yml installs
# Each pinned file is a GitHub release asset. It is pinned with its SHA-256
# sum (except the Conan link, which has none), the "digest" GitHub shows for
# it. The asset is downloaded and checked against it; a source archive must
# also hold the directory the build uses (pcre2-X.Y, zlib-X.Y, openssl-X.Y.Z),
# and the libModSecurity package must have the build provenance attestation
# that test.yml requires as well.
#
# Writes one Markdown list item per update to the file given as the first
# argument ("- PCRE2 10.48 → 10.49 (<release URL>)"), for the pull request
# that update-pinned-versions.yml opens; the file is empty when every pin is
# current. A pin that fails a check keeps its version: the others are still
# updated, and the script exits 1 at the end. The files are rewritten, and
# then the list written, only once every pin is checked: a script that stops
# before leaves the files as they were, and a script that stops while writing
# them leaves the list empty. The optional second argument is a file with
# updates to leave out ("PCRE2 10.49"), one per line: those that a maintainer
# has rejected. A later release is proposed again.
#
# Needs gh (GH_TOKEN in CI), curl, tar and sha256sum.
set -Eeuo pipefail
# The checks for each pin handle their own failures (see below). Any other
# failing command stops the script, named in an error annotation.
trap 'echo "::error::update-pinned-versions.sh line ${LINENO}: \"${BASH_COMMAND}\" failed (exit status $?)"' ERR

if [[ "$#" -lt 1 || "$#" -gt 2 ]]; then
  echo "usage: $0 <changes file> [<rejected file>]" >&2
  exit 1
fi

changes="$1"
rejected="${2:-/dev/null}"
if [[ ! -r "$rejected" ]]; then
  echo "::error::cannot read the rejected updates: ${rejected}"
  exit 1
fi
: > "$changes"
root="$(cd "$(dirname "$0")/../.." && pwd)"
# the pinned files, relative to the repository root
pins=.github/scripts/resolve-nginx-ref.sh
docker=win32/docker/Dockerfile
readme=win32/README.md
files=("$pins" "$docker" "$readme")

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# The updates are made in copies of the pinned files: stage.$stage holds every
# update so far. Each update edits a new copy of it, which becomes the stage
# only when every edit succeeds, so that a failed update leaves no trace.
stage=0
copies=0
for file in "${files[@]}"; do
  mkdir -p "$work/stage.0/$(dirname "$file")"
  cp "$root/$file" "$work/stage.0/$file"
done

# Per pin: its name in read_pin and update_files, the GitHub repository, the
# name of the release asset before and after the version, the release tag
# ({v} for the version; * for any tag, which the pinned files record), which
# releases count as an update, and the name shown in the pull request.
# Updates:
#   any    every release
#   major  the same major version: a new OpenSSL major needs a check of the
#          nginx releases that support it, as OPENSSL4_MIN_NGINX records, a new
#          Conan major can change the commands that the build runs, and the
#          module is written for libModSecurity v3
#   minor  the same minor version, for the OpenSSL 3.5 LTS series
pin_list=(
  "PCRE2    PCRE2Project/pcre2                  pcre2-             .tar.gz                       pcre2-{v}   any   PCRE2"
  "ZLIB     madler/zlib                         zlib-              .tar.gz                       v{v}        any   zlib"
  "OPENSSL  openssl/openssl                     openssl-           .tar.gz                       openssl-{v} major OpenSSL"
  "OPENSSL3 openssl/openssl                     openssl-           .tar.gz                       openssl-{v} minor OpenSSL"
  "GIT      git-for-windows/git                 Git-               -64-bit.exe                   *           any   Git for Windows"
  "CONAN    conan-io/conan                      conan-             -windows-x86_64-installer.exe {v}         major Conan"
  "PERL     StrawberryPerl/Perl-Dist-Strawberry strawberry-perl-   -64bit.msi                    *           any   Strawberry Perl"
  "MSYS2    msys2/msys2-installer               msys2-base-x86_64- .sfx.exe                      *           any   MSYS2"
  "MODSEC   owasp-modsecurity/ModSecurity       libmodsecurity-v   -windows-x64.zip              v{v}        major libModSecurity"
)

# Prints "tag<TAB>asset name<TAB>digest" for each asset of the releases of
# repository $1, without drafts and pre-releases. Each repository is asked
# once; returns 1 when the GitHub API fails.
release_assets() {
  local repository="$1"
  local list="$work/${repository//\//_}.assets"
  if [[ ! -f "$list" ]]; then
    if ! gh api --paginate "repos/${repository}/releases?per_page=100" \
         --jq '.[] | select((.draft or .prerelease) | not) | {tag: .tag_name, asset: .assets[]}
               | [.tag, .asset.name, (.asset.digest // "")] | @tsv' > "$list.part"; then
      rm -f "$list.part"
      return 1
    fi
    mv "$list.part" "$list" || return 1
  fi
  cat "$list"
}

# Prints the value of the only line of file $1 that is $2, the value and $3.
# Fails when there is no such line or more than one, or when the value holds
# other characters than letters, digits, ".", "_" and "-".
line_value() {
  local file="$1" before="$2" after="$3"
  BEFORE="$before" AFTER="$after" awk '
    BEGIN { b = ENVIRON["BEFORE"]; a = ENVIRON["AFTER"] }
    length($0) > length(b) + length(a) && substr($0, 1, length(b)) == b \
      && substr($0, length($0) - length(a) + 1) == a {
      lines++
      value = substr($0, length(b) + 1, length($0) - length(b) - length(a))
    }
    END {
      if (lines != 1 || value !~ /^[A-Za-z0-9._-]+$/) exit 1
      print value
    }' "$file"
}

# Prints the version in asset name $1: the text between the two parts of the
# asset name of the pin.
asset_version() {
  local asset="$1" version
  [[ "$asset" == "${asset_prefix}"*"${asset_suffix}" ]] || return 1
  version="${asset#"$asset_prefix"}"
  printf '%s\n' "${version%"$asset_suffix"}"
}

# Reads the pinned version, release tag and SHA-256 sum of pin $1 from the
# stage into current, current_tag and current_sha256 (empty for Conan, which is
# pinned without a sum). Fails when a line is missing or not unique.
read_pin() {
  local pin="$1" from="$work/stage.$stage" asset
  current_tag=""
  current_sha256=""
  case "$pin" in
    PCRE2 | ZLIB | OPENSSL | OPENSSL3)
      current=$(line_value "$from/$pins" "${pin}_VERSION=\"" '"') \
        && current_sha256=$(line_value "$from/$pins" "${pin}_SHA256=\"" '"')
      ;;
    GIT)
      current_tag=$(line_value "$from/$docker" "ARG GIT_TAG=" "") \
        && asset=$(line_value "$from/$docker" "ARG GIT_BINARY=" "") \
        && current=$(asset_version "$asset") \
        && current_sha256=$(line_value "$from/$docker" "ARG GIT_SHA256=" "")
      ;;
    CONAN)
      # as win32-readme.yml reads it (two such links give two lines, which the
      # check of the version rejects)
      current=$(sed -n 's/^ \* \[Conan package manager \([0-9.]*\)\](.*$/\1/p' "$from/$readme")
      ;;
    PERL)
      current=$(line_value "$from/$docker" "ARG PERL_VERSION=" "") \
        && current_tag=$(line_value "$from/$docker" "ARG PERL_TAG=" "") \
        && current_sha256=$(line_value "$from/$docker" "ARG PERL_SHA256=" "")
      ;;
    MSYS2)
      current_tag=$(line_value "$from/$docker" "ARG MSYS2_TAG=" "") \
        && asset=$(line_value "$from/$docker" "ARG MSYS2_BINARY=" "") \
        && current=$(asset_version "$asset") \
        && current_sha256=$(line_value "$from/$docker" "ARG MSYS2_SHA256=" "")
      ;;
    MODSEC)
      current=$(line_value "$from/$docker" "ARG MOD_SECURITY_VERSION=" "") \
        && current_sha256=$(line_value "$from/$docker" "ARG MOD_SECURITY_SHA256=" "")
      ;;
    *)
      return 1
      ;;
  esac
}

# Replaces the text $2 with $3 in file $1. Returns 3 when the file does not
# hold $2 exactly once, and another status when it cannot be read or written.
replace_once() {
  local file="$1" old="$2" new="$3"
  OLD="$old" NEW="$new" awk '
    BEGIN { old = ENVIRON["OLD"]; new = ENVIRON["NEW"] }
    {
      line = $0
      out = ""
      while ((i = index(line, old)) > 0) {
        found++
        out = out substr(line, 1, i - 1) new
        line = substr(line, i + length(old))
      }
      print out line
    }
    END { exit (found == 1 ? 0 : 3) }' "$file" > "$file.new" \
    && mv "$file.new" "$file"
}

# Replaces the text $2 with $3 in the copy of pinned file $1 under $next.
edit() {
  local file="$1" old="$2" new="$3" status=0
  replace_once "$next/$file" "$old" "$new" || status=$?
  case "$status" in
    0) return 0 ;;
    3) echo "::error::$file does not hold \"$old\" exactly once" ;;
    *) echo "::error::could not rewrite the copy of $file (exit status ${status})" ;;
  esac
  return 1
}

# Rewrites the lines of pin $1 under $next, from version $2 (release tag $3,
# SHA-256 sum $4) to version $5 (tag $6, sum $7).
update_files() {
  local pin="$1" old="$2" old_tag="$3" old_sha256="$4" new="$5" new_tag="$6" new_sha256="$7"
  local old_asset="${asset_prefix}${old}${asset_suffix}"
  local new_asset="${asset_prefix}${new}${asset_suffix}"
  local download="https://github.com/${repo}/releases/download"
  local old_git new_git
  case "$pin" in
    PCRE2 | ZLIB | OPENSSL | OPENSSL3)
      edit "$pins" "${pin}_VERSION=\"${old}\"" "${pin}_VERSION=\"${new}\"" \
        && edit "$pins" "${pin}_SHA256=\"${old_sha256}\"" "${pin}_SHA256=\"${new_sha256}\""
      ;;
    GIT)
      # the README names the Git version of the tag: 2.56.1 for v2.56.1.windows.2
      old_git="${old_tag#v}"
      new_git="${new_tag#v}"
      edit "$docker" "ARG GIT_TAG=${old_tag}" "ARG GIT_TAG=${new_tag}" \
        && edit "$docker" "ARG GIT_BINARY=${old_asset}" "ARG GIT_BINARY=${new_asset}" \
        && edit "$docker" "ARG GIT_SHA256=${old_sha256}" "ARG GIT_SHA256=${new_sha256}" \
        && edit "$readme" \
             "[Git for Windows ${old_git%%.windows.*}](${download}/${old_tag}/${old_asset})" \
             "[Git for Windows ${new_git%%.windows.*}](${download}/${new_tag}/${new_asset})"
      ;;
    CONAN)
      edit "$readme" \
        "[Conan package manager ${old}](${download}/${old_tag}/${old_asset})" \
        "[Conan package manager ${new}](${download}/${new_tag}/${new_asset})"
      ;;
    PERL)
      edit "$docker" "ARG PERL_VERSION=${old}" "ARG PERL_VERSION=${new}" \
        && edit "$docker" "ARG PERL_TAG=${old_tag}" "ARG PERL_TAG=${new_tag}" \
        && edit "$docker" "ARG PERL_SHA256=${old_sha256}" "ARG PERL_SHA256=${new_sha256}" \
        && edit "$readme" \
             "[Strawberry Perl for Windows ${old}](${download}/${old_tag}/${old_asset})" \
             "[Strawberry Perl for Windows ${new}](${download}/${new_tag}/${new_asset})"
      ;;
    MSYS2)
      edit "$docker" "ARG MSYS2_TAG=${old_tag}" "ARG MSYS2_TAG=${new_tag}" \
        && edit "$docker" "ARG MSYS2_BINARY=${old_asset}" "ARG MSYS2_BINARY=${new_asset}" \
        && edit "$docker" "ARG MSYS2_SHA256=${old_sha256}" "ARG MSYS2_SHA256=${new_sha256}"
      ;;
    MODSEC)
      edit "$docker" "ARG MOD_SECURITY_VERSION=${old}" "ARG MOD_SECURITY_VERSION=${new}" \
        && edit "$docker" "ARG MOD_SECURITY_SHA256=${old_sha256}" \
             "ARG MOD_SECURITY_SHA256=${new_sha256}"
      ;;
    *)
      echo "::error::no files to update for ${pin}"
      return 1
      ;;
  esac
}

entries=()
failed=0
for entry in "${pin_list[@]}"; do
  read -r var repo asset_prefix asset_suffix tag_format track name <<< "$entry"

  if ! read_pin "$var" \
     || [[ ! "$current" =~ ^[0-9]+(\.[0-9]+)*$ || ! "$current_sha256" =~ ^([0-9a-f]{64})?$ ]]; then
    echo "::error::the pinned files have no single version and SHA-256 line for ${var}"
    failed=1
    continue
  fi
  if [[ "$tag_format" != "*" ]]; then
    current_tag="${tag_format//\{v\}/$current}"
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
  # go on with the next pin, instead of stopping the script (set -e).
  if ! assets=$(release_assets "$repo"); then
    echo "::error::could not list the releases of ${repo} for ${var}"
    failed=1
    continue
  fi
  # "version<TAB>tag<TAB>digest" of each asset that is named like the pinned
  # one, with a version in the series
  candidates=$(PREFIX="$asset_prefix" SUFFIX="$asset_suffix" SERIES="$series" awk -F'\t' '
    BEGIN { p = ENVIRON["PREFIX"]; s = ENVIRON["SUFFIX"]; series = ENVIRON["SERIES"] }
    length($2) > length(p) + length(s) && substr($2, 1, length(p)) == p \
      && substr($2, length($2) - length(s) + 1) == s {
      v = substr($2, length(p) + 1, length($2) - length(p) - length(s))
      if (v ~ /^[0-9]+(\.[0-9]+)*$/ && (series == "" || index(v, series) == 1))
        print v "\t" $1 "\t" $3
    }' <<< "$assets")
  latest=$(cut -f1 <<< "$candidates" | sort -V | tail -n 1)
  if [[ -z "$latest" ]]; then
    echo "::error::no release of ${repo} has a ${asset_prefix}${series}*${asset_suffix}"
    failed=1
    continue
  fi
  if [[ "$latest" == "$current" \
        || "$(printf '%s\n' "$current" "$latest" | sort -V | tail -n 1)" == "$current" ]]; then
    echo "${var}: ${current} is the newest ${name} ${series:+${series}x }release"
    continue
  fi
  if grep -Fxq -- "${name} ${latest}" "$rejected"; then
    echo "::notice::${var}: ${latest} was rejected in a closed pull request, staying at ${current}"
    continue
  fi

  asset="${asset_prefix}${latest}${asset_suffix}"
  # (compared as strings: awk would take 1.4 and 1.40 for the same number)
  release=$(LATEST="$latest" awk -F'\t' '$1 "" == ENVIRON["LATEST"] ""' <<< "$candidates")
  if [[ "$release" == *$'\n'* ]]; then
    echo "::error::more than one release of ${repo} has ${asset}"
    failed=1
    continue
  fi
  IFS=$'\t' read -r _ tag digest <<< "$release"
  if [[ ! "$tag" =~ ^[A-Za-z0-9._-]+$ \
        || ( "$tag_format" != "*" && "$tag" != "${tag_format//\{v\}/$latest}" ) ]]; then
    echo "::error::${asset} of ${repo} is in release ${tag}, not ${tag_format//\{v\}/$latest}"
    failed=1
    continue
  fi
  sha256="${digest#sha256:}"
  if [[ "$digest" != "sha256:${sha256}" || ! "$sha256" =~ ^[0-9a-f]{64}$ ]]; then
    echo "::error::${asset} of release ${tag} of ${repo} has no SHA-256 digest"
    failed=1
    continue
  fi

  # the URL that the build downloads from; GitHub redirects release
  # downloads to its asset host, over HTTPS only
  url="https://github.com/${repo}/releases/download/${tag}/${asset}"
  if ! curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 --retry-all-errors \
       -o "$work/$asset" "$url"; then
    echo "::error::failed to download $url"
    failed=1
    continue
  fi
  if ! echo "${sha256}  $work/$asset" | sha256sum -c --quiet -; then
    echo "::error::$url does not match the digest of its release asset"
    failed=1
    continue
  fi
  # The digest only shows that this is the file of the release, not that the
  # release workflow of the tag has built it (v3.0.19 has no attestation).
  if [[ "$var" == MODSEC ]] \
     && ! gh attestation verify "$work/$asset" -R "$repo" \
            --signer-workflow "${repo}/.github/workflows/release-windows.yml" \
            --source-ref "refs/tags/${tag}"; then
    echo "::error::$url has no build provenance attestation of the release workflow for ${tag}"
    rm -f "$work/$asset" || true
    failed=1
    continue
  fi
  # a source archive (the image build checks the installers and the
  # libModSecurity package, by using them)
  archive=false
  if [[ "$asset" == *.tar.gz ]]; then
    archive=true
    if ! top=$(tar -tzf "$work/$asset" | cut -d/ -f1 | sort -u); then
      top="no readable tar.gz"
    fi
  fi
  rm -f "$work/$asset" || true  # the EXIT trap removes it otherwise
  if "$archive" && [[ "$top" != "${asset%.tar.gz}" ]]; then
    echo "::error::$asset does not hold only ${asset%.tar.gz}/ (found: ${top//$'\n'/ })"
    failed=1
    continue
  fi

  copies=$((copies + 1))
  next="$work/stage.$copies"
  if ! cp -R "$work/stage.$stage" "$next"; then
    echo "::error::could not copy the pinned files for ${var}"
    failed=1
    continue
  fi
  if ! update_files "$var" "$current" "$current_tag" "$current_sha256" "$latest" "$tag" "$sha256"; then
    echo "::error::${var} stays ${current}"
    failed=1
    continue
  fi
  stage=$copies
  entries+=("- ${name} ${current} → ${latest} (https://github.com/${repo}/releases/tag/${tag})")
  echo "${var}: ${current} -> ${latest} (SHA-256 ${sha256})"
done

# The files first, then the list: update-pinned-versions.yml commits nothing
# without a list.
if [[ "${#entries[@]}" -gt 0 ]]; then
  for file in "${files[@]}"; do
    cp "$work/stage.$stage/$file" "$root/$file"
  done
  printf '%s\n' "${entries[@]}" > "$changes.part"
  mv "$changes.part" "$changes"
fi

exit "$failed"
