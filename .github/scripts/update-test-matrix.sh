#!/usr/bin/env bash
# Keeps the lists of .github/test-matrix.yml, the matrix of
# .github/workflows/test.yml, current:
#  * nginx_version: adds an "X.Y.x" line above the listed series (and below
#    "master") for each nginx release series that is newer than the newest one
#    listed, as "X.Y.x" or "release-X.Y.Z"; no series is removed. nginx
#    has no LTS: a series with an even minor version is stable (fixes
#    only; nginx.org lists the older ones as legacy), one with an odd minor
#    version is mainline (new features; only the newest gets releases). The
#    "# mainline" and "# stable" comments mark the newest series of each; they
#    move only together with a new series. The GitHub releases of nginx name
#    the kind too ("... mainline version has been released"): the script
#    checks that they match, and requires a kind before adding a new series.
#  * os: the ubuntu-NN.04 images (x64) of the GitHub-hosted runners, as
#    actions/runner-images lists them (see "Runner images" below). An image is
#    added once the "Available Images" table lists it without a beta or
#    preview badge. It is dropped once it is deprecated, an announcement says
#    it will be (GitHub fails jobs on it in brownouts before it removes it),
#    or the table no longer lists it. Images older than the newest one listed
#    are not added. The list stays as it is when no image would be left, with
#    the new ones counted. The jobs that name their runner themselves (the
#    includes of test.yml, runs-on) keep it: one on a deprecated, announced or
#    removed image is reported, for a change by hand.
#  * windows_os: reports deprecated, announced or removed images. No Windows
#    runner is added or removed automatically: changing the image changes its
#    MSVC toolchain and needs a review.
#
# Writes one Markdown list item per change to the file given as the first
# argument ("- add nginx 1.32.x (stable): <release URL>"), for the pull
# request that update-pinned-versions.yml opens; the file is empty when the
# lists are current. A part (nginx, Ubuntu) that fails a check leaves its
# lines as they were: the other part is still updated, and the script exits 1
# at the end. test-matrix.yml is rewritten, and then the list written, only
# once both parts are done. The optional second argument is a file with changes
# to leave out ("add nginx 1.32.x", "add ubuntu-26.04", "drop ubuntu-22.04
# (deprecated)"), one per line: those that a maintainer has rejected.
#
# Needs gh (GH_TOKEN in CI), yq and jq.
set -Eeuo pipefail
# Each part handles the failures it checks for (see below). Any other failing
# command stops the script, named in an error annotation.
trap 'echo "::error::update-test-matrix.sh line ${LINENO}: \"${BASH_COMMAND}\" failed (exit status $?)"' ERR

if [[ "$#" -lt 1 || "$#" -gt 2 ]]; then
  echo "usage: $0 <changes file> [<rejected file>]" >&2
  exit 1
fi

changes="$1"
rejected="${2:-/dev/null}"
if [[ ! -r "$rejected" ]]; then
  echo "::error::cannot read the rejected changes: ${rejected}"
  exit 1
fi
: > "$changes"
root="$(cd "$(dirname "$0")/../.." && pwd)"
matrix=.github/test-matrix.yml
# the line before each list, after its indentation
nginx_key="nginx_version:"
os_key="os:"
windows_key="windows_os:"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# The changes are made in copies of test-matrix.yml: stage.$stage holds every
# change so far. Each part edits a new copy of it, $next, which becomes the
# stage only when the part ends without a failure, so that a failed part
# leaves no trace.
stage=0
copies=0
cp "$root/$matrix" "$work/stage.0"
# Never begin an update with an invalid matrix; do not withdraw its PR.
bash "$root/.github/scripts/validate-test-matrix.sh" "$work/stage.0" || exit 1

# Prints "line number<TAB>indentation width<TAB>item<TAB>item as it is
# written<TAB>comment" for each item of the YAML list that follows the only
# line of file $1 that is $2 after its indentation (a comment may follow): its
# "- " lines, up to the first line that is no item, comment or blank line. The
# item is without quotes, the comment without "#". Fails when there is no such
# line, more than one, or no item.
list_items() {
  local file="$1" key="$2"
  KEY="$key" awk '
    BEGIN { key = ENVIRON["KEY"] }
    {
      line = $0
      sub(/^ +/, "", line)
      name = line
      sub(/ +(#.*)?$/, "", name)
    }
    in_list && line !~ /^(- |#|$)/ { in_list = 0 }
    in_list && line ~ /^- / {
      written = substr(line, 3)
      comment = ""
      if ((i = index(written, " #")) > 0) {
        comment = substr(written, i + 2)
        written = substr(written, 1, i - 1)
      }
      gsub(/^ +| +$/, "", written)
      gsub(/^ +| +$/, "", comment)
      item = written
      if (item ~ /^(".*"|\047.*\047)$/) item = substr(item, 2, length(item) - 2)
      print NR "\t" (length($0) - length(line)) "\t" item "\t" written "\t" comment
      items++
    }
    name == key { keys++; in_list = 1 }
    END { exit (keys == 1 && items > 0 ? 0 : 1) }' "$file"
}

# Checks that list_items reads the same names as yq from list $1 of
# test-matrix.yml, so that another way to write the list, such as
# "os: [ubuntu-24.04]", is reported and never edited wrongly.
check_layout() {
  local key="$1" items names
  names=$(yq -o=json -I=0 '.' "$work/stage.0" | jq -r --arg key "${key%:}" '.[$key][]')
  if ! items=$(list_items "$work/stage.0" "$key") || [[ "$(cut -f3 <<< "$items")" != "$names" ]]; then
    echo "::error file=${matrix}::cannot edit the ${key} list: write it as one \"- name\" line per entry, below its key"
    return 1
  fi
}

# Edits line $2 of the copy $next: "replace" it, which must be $3, with $4;
# "delete" it, which must be $3; or "insert" $4 before it (the line after the
# last one appends $4).
edit_line() {
  local op="$1" n="$2" old="$3" new="$4" status=0
  OP="$op" N="$n" OLD="$old" NEW="$new" awk '
    BEGIN { op = ENVIRON["OP"]; n = ENVIRON["N"] + 0; old = ENVIRON["OLD"]; new = ENVIRON["NEW"] }
    NR == n {
      found = 1
      if (op == "insert") print new
      else if ($0 != old) bad = 1
      else if (op == "replace") { print new; next }
      else if (op == "delete") next
      else bad = 1
    }
    { print }
    END {
      if (op == "insert" && n == NR + 1) { print new; found = 1 }
      exit (found && !bad ? 0 : 3)
    }' "$next" > "$next.new" && mv "$next.new" "$next" || status=$?
  case "$status" in
    0) return 0 ;;
    3) echo "::error::cannot ${op} line ${n} of the copy of ${matrix}: it is not \"${old}\"" ;;
    *) echo "::error::could not rewrite the copy of ${matrix} (exit status ${status})" ;;
  esac
  return 1
}

# Prints line $1 of the copy $next.
line_of() {
  local n="$1"
  N="$n" awk 'NR == ENVIRON["N"] + 0 { print; exit }' "$next"
}

# Prints the list item $2 indented by $1 spaces, with comment $3 if not empty.
item_line() {
  local width="$1" item="$2" comment="$3"
  printf '%*s- %s%s\n' "$width" "" "$item" "${comment:+  # ${comment}}"
}

# Makes a new copy of the stage: $next.
new_copy() {
  copies=$((copies + 1))
  next="$work/stage.$copies"
  cp "$work/stage.$stage" "$next"
}

# Whether a maintainer has rejected change $1; says so.
is_rejected() {
  local change="$1"
  grep -Fxq -- "$change" "$rejected" || return 1
  echo "::notice::\"${change}\" was rejected in a closed pull request: leaving it out"
}

# Prints the newest of the versions on standard input.
newest() {
  sort -V | tail -n 1
}

# Whether version $1 is newer than version $2, both X.Y.
is_newer() {
  local major="${1%%.*}" minor="${1#*.}" other_major="${2%%.*}" other_minor="${2#*.}"
  if [[ "$major" != "$other_major" ]]; then
    (( 10#$major > 10#$other_major ))
  else
    (( 10#$minor > 10#$other_minor ))
  fi
}

# Prints the series X.Y that entry $1 of the nginx_version list ("X.Y.x" or
# "release-X.Y.Z") builds, or nothing ("master").
series_of() {
  local item="$1"
  if [[ "$item" =~ ^([0-9]+\.[0-9]+)\.x$ || "$item" =~ ^release-([0-9]+\.[0-9]+)\.[0-9]+$ ]]; then
    echo "${BASH_REMATCH[1]}"
  fi
}

# Prints the kind of nginx series $1 by its minor version: mainline or stable.
series_kind() {
  local series="$1"
  if (( ${series#*.} % 2 )); then
    echo mainline
  else
    echo stable
  fi
}

# nginx: the release series of nginx/nginx. Sets nginx_done=1 when it ends
# without a failure, with the changes in $next and nginx_entries.
update_nginx() {
  local releases items listed newest_listed series_list mainline stable
  local series tag url kind named n width item written comment want

  # "series<TAB>tag<TAB>URL<TAB>kind it names" of each release
  if ! releases=$(gh api --paginate "repos/nginx/nginx/releases?per_page=100" \
       --jq '.[] | select((.draft or .prerelease) | not)
             | select(.tag_name | test("^release-[0-9]+\\.[0-9]+\\.[0-9]+$"))
             | [(.tag_name | ltrimstr("release-") | split(".") | .[0:2] | join(".")),
                .tag_name, .html_url,
                ((.body // "") | capture("^[^ ]+ (?<kind>mainline|stable) version").kind // "")]
             | @tsv'); then
    echo "::error::could not list the releases of nginx/nginx"
    return 0
  fi
  if [[ -z "$releases" ]]; then
    echo "::error::nginx/nginx has no release-X.Y.Z release"
    return 0
  fi
  # GitHub lists the releases by date: sort them by version, so that the first
  # one of a series is its newest, also after a late fix for an older one
  releases=$(sort -t $'\t' -k2,2Vr <<< "$releases")
  series_list=$(cut -f1 <<< "$releases" | sort -u -V)

  # The kind that the newest release of each series names (releases from
  # before nginx did leave it empty) must match the minor version.
  while read -r series; do
    named=$(SERIES="$series" awk -F'\t' '$1 "" == ENVIRON["SERIES"] "" { print $4; exit }' <<< "$releases")
    kind=$(series_kind "$series")
    if [[ -n "$named" && "$named" != "$kind" ]]; then
      echo "::error::the newest nginx ${series} release calls itself ${named}, but a minor version of ${series#*.} is ${kind}"
      return 0
    fi
  done <<< "$series_list"
  mainline=$(awk -F. '$2 % 2 == 1' <<< "$series_list" | newest)
  stable=$(awk -F. '$2 % 2 == 0' <<< "$series_list" | newest)
  if [[ -z "$mainline" || -z "$stable" ]]; then
    echo "::error::the nginx releases have no mainline or no stable series"
    return 0
  fi

  items=$(list_items "$work/stage.$stage" "$nginx_key")
  listed=$(cut -f3 <<< "$items" | while read -r item; do series_of "$item"; done)
  if [[ -z "$listed" ]]; then
    echo "::notice::the ${nginx_key} list of ${matrix} names no release series: there is none to compare the nginx releases with"
    nginx_done=1
    return 0
  fi
  newest_listed=$(newest <<< "$listed")

  new_copy
  # each newer series, oldest first, above the newest one listed: the list
  # stays newest first
  while read -r series; do
    if ! is_newer "$series" "$newest_listed"; then
      continue
    fi
    if is_rejected "add nginx ${series}.x"; then
      continue
    fi
    IFS=$'\t' read -r _ tag url named < <(SERIES="$series" awk -F'\t' '$1 "" == ENVIRON["SERIES"] "" { print; exit }' <<< "$releases")
    if [[ "$url" != "https://github.com/nginx/nginx/releases/tag/${tag}" ]]; then
      echo "::error::nginx release ${tag} has the URL ${url}"
      return 0
    fi
    # Older releases may predate the mainline/stable wording, but a new
    # series must confirm the classification before it enters the matrix.
    if [[ -z "$named" ]]; then
      echo "::error::the newest nginx ${series} release does not name its kind (mainline or stable): ${url}"
      return 0
    fi
    items=$(list_items "$next" "$nginx_key")
    IFS=$'\t' read -r n width _ < <(awk -F'\t' '$3 != "master" { print; exit }' <<< "$items")
    edit_line insert "$n" "" "$(item_line "$width" "\"${series}.x\"" "")" || return 0
    nginx_entries+=("- add nginx ${series}.x ($(series_kind "$series")): ${url}")
  done <<< "$series_list"

  if [[ "${#nginx_entries[@]}" -eq 0 ]]; then
    echo "nginx: ${newest_listed}.x stays the newest series of the list (mainline ${mainline}.x, stable ${stable}.x)"
    nginx_done=1
    return 0
  fi

  # the "# mainline" and "# stable" comments; other comments stay
  items=$(list_items "$next" "$nginx_key")
  while IFS=$'\t' read -r n width item written comment; do
    series=$(series_of "$item")
    if [[ -z "$series" || ! "$comment" =~ ^(mainline|stable|)$ ]]; then
      continue
    fi
    case "$series" in
      "$mainline") want=mainline ;;
      "$stable") want=stable ;;
      *) want="" ;;
    esac
    if [[ "$want" != "$comment" ]]; then
      edit_line replace "$n" "$(line_of "$n")" "$(item_line "$width" "$written" "$want")" || return 0
    fi
  done <<< "$items"

  echo "nginx: added $(printf '%s\n' "${nginx_entries[@]}" | cut -d' ' -f4 | tr '\n' ' ')(mainline ${mainline}.x, stable ${stable}.x)"
  nginx_done=1
}

# --- Runner images ---------------------------------------------------------
# The runner labels that the lists and the workflows name, per image family
# Windows images also publish explicit Visual Studio labels, such as
# windows-2025-vs2026. Match the complete label wherever runners are read.
windows_labels='windows-[0-9][0-9][0-9][0-9](-vs[0-9][0-9][0-9][0-9])?'
runner_labels="ubuntu-[0-9]+\\.04|macos-[0-9]+|${windows_labels}|xcode-[0-9]+"
images_url="https://github.com/actions/runner-images#available-images"

# Reads what actions/runner-images says about its images into $images, one
# line each:
#  * "label<TAB>status<TAB>link" for each runner label of the "Available
#    Images" table of its README: the status is ga, beta (the row says beta or
#    preview) or deprecated (the row says deprecated); the link is the
#    announcement that the deprecated badge links to, or else the README of
#    the image. The README has had these as links, "[deprecated](issue)", as
#    HTML, "<sup>beta</sup>", as code, "`beta`", and as images,
#    "![Deprecated](https://img.shields.io/...)", in different columns: the
#    words count anywhere in the row, but not in the target of a link
#  * "announced<TAB>label<TAB>issue URL" for each image that an open issue
#    labeled Announcement (only the maintainers of actions/runner-images label
#    issues) says will be deprecated or retired. GitHub posts these months
#    ahead, and does not always mark the image in the table. Either
#     - the title names the image: "[Ubuntu] The Ubuntu 22 based runner images
#       will begin deprecation on ...", "The `macOS 12` Actions runner image
#       will begin deprecation ...", "[macOS] macOS 14 Sonoma retirement: ...",
#       but not a tool on an image ("Deprecation of Clang 14 on Ubuntu 22.04
#       based runner images") or another image ("Ubuntu 26.04 runner images are
#       now generally available and replace the deprecated ..."). A Windows announcement also applies to an
#       explicit Visual Studio alias when both labels currently link to the
#       same image README.
#     - or the title or text names labels: "The Visual Studio 2026 image labels
#       `windows-2025-vs2026` and `windows-11-vs2026-arm` will begin
#       deprecation on ...", "the deprecation process for `ubuntu-22.04`". Only
#       these labels, not the ones that the text suggests instead.
# Sets images_read=1 when it ends without a failure.
read_images() {
  local readme="$work/runner-images.md" announcements announced aliases

  if ! gh api repos/actions/runner-images/readme -H "Accept: application/vnd.github.raw+json" > "$readme"; then
    echo "::error::could not read the README of actions/runner-images"
    return 0
  fi
  if ! announcements=$(gh api --paginate "repos/actions/runner-images/issues?labels=Announcement&state=open&per_page=100" \
       --jq '.[] | select(.pull_request | not) | [.html_url, .title, (.body // "")] | @tsv'); then
    echo "::error::could not list the announcements of actions/runner-images"
    return 0
  fi
  # the table, with the reference links of the README ("[ubuntu-26.04]: URL")
  images=$(LABELS="$runner_labels" awk '
    BEGIN { labels = "^(" ENVIRON["LABELS"] ")$" }
    NR == FNR {
      if ($0 ~ /^\[[^]]+\]: https:\/\/github\.com\/[^ ]+$/) {
        i = index($0, "]: ")
        ref[substr($0, 2, i - 2)] = substr($0, i + 3)
      }
      next
    }
    /^## / { in_section = ($0 == "## Available Images") }
    in_section && /^\|/ {
      # the row without the targets of its links and without its HTML tags
      text = tolower($0)
      gsub(/\]\([^)]*\)/, "]", text)
      gsub(/<[^>]*>/, " ", text)
      status = "ga"
      if (text ~ /[^a-z]deprecated[^a-z]/) status = "deprecated"
      else if (text ~ /[^a-z](beta|preview)[^a-z]/) status = "beta"
      link = ""
      if (status == "deprecated" && match($0, /\]\(https:\/\/github\.com\/actions\/runner-images\/issues\/[0-9]+\)/))
        link = substr($0, RSTART + 2, RLENGTH - 3)
      else {
        # the column that holds only "[ubuntu-26.04]"
        n = split($0, f, "|")
        for (i = 2; i < n && link == ""; i++) {
          gsub(/^ +| +$/, "", f[i])
          if (f[i] ~ /^\[[^]]+\]$/) link = ref[substr(f[i], 2, length(f[i]) - 2)]
        }
      }
      # the labels are written as `label`
      count = split($0, part, "`")
      for (i = 2; i <= count; i += 2)
        if (part[i] ~ labels) print part[i] "\t" status "\t" link
    }' "$readme" "$readme")
  if ! grep -qE $'\tga\t' <<< "$images"; then
    echo "::error::the Available Images table of actions/runner-images lists no generally available runner label"
    return 0
  fi
  # the announcements of the deprecation or retirement of an image
  announced=$(LABELS="$runner_labels" awk -F'\t' '
    BEGIN {
      labels = "^(" ENVIRON["LABELS"] ")$"
      label = "`[a-z]+-[0-9][a-z0-9.-]*`"
      group = label "((,| and| or|, and|, or) " label ")*"
      # "will begin deprecation", "are now deprecated", "has been retired",
      # with no other words in between; "has deprecated" is about a tool
      ends = " (will|is|are|(has|have)( now| also)* (been|begun|started))" \
        "( (be|being|begin|start|now|also|soon|fully|going|to|scheduled|for|its|the))*" \
        " (deprecat|retir|unsupported)"
      rule["verb"] = group "( (runner|image|label)s?)*" ends
      rule["noun"] = "(deprecation|retirement)( process)? (of|for) (the )?" group
      in_title = "(ubuntu|macos|windows( server)?)[ `]+[0-9]+(\\.[0-9]+)?`?( [a-z]+)?" \
        " ((based |actions )?runner images?" ends "|retirement)"
      # what follows "will retire" and "is retiring" if the image is retired
      when = "(on|in|by|from|after|before|until|through|during|within|over|at|around|as|and|with" \
        "|no|soon|starting|beginning|effective|this|next|later|early|today|january|february|march|april|may|june|july|august" \
        "|september|october|november|december|[0-9]+[-/][0-9/-]+)"
    }
    function announce(image) {
      if (!seen[image "\t" $1]++) print "announced\t" image "\t" $1
    }
    # whether a match between "before" and "rest" is about a tool: "Clang 14 on
    # `ubuntu-22.04` will be deprecated", "`ubuntu-22.04` will start the
    # deprecation of Clang 14", "`ubuntu-22.04` will be retiring Clang 14"
    function about_tool(before, rest) {
      return before ~ /(^|[^a-z])(on|in|from|to|with)( the)? $/ ||
        rest ~ /^(ion|ement) of / ||
        (rest ~ /^(e|es|ing) [a-z0-9`.]/ && rest !~ ("^(e|es|ing) " when "([^a-z]|$)"))
    }
    # every part of the announcement that matches a rule, for its labels
    function announce_labels(which,    rest, before, hit, name, count, i) {
      rest = tolower($2 "\\n" $3)  # @tsv writes a newline as \n
      while (match(rest, rule[which])) {
        hit = substr(rest, RSTART, RLENGTH)
        before = substr(rest, 1, RSTART - 1)
        rest = substr(rest, RSTART + RLENGTH)
        if (which == "verb" && about_tool(before, rest)) continue
        count = split(hit, name, "`")
        for (i = 2; i <= count; i += 2)
          if (name[i] ~ labels) announce(name[i])
      }
    }
    {
      announce_labels("verb")
      announce_labels("noun")
      title = tolower($2)
      if (!match(title, in_title)) next
      image = substr(title, RSTART, RLENGTH)
      if (about_tool(substr(title, 1, RSTART - 1), substr(title, RSTART + RLENGTH))) next
      family = image
      sub(/[ `].*/, "", family)
      match(image, /[0-9]+(\.[0-9]+)?/)
      version = substr(image, RSTART, RLENGTH)
      if (family == "ubuntu" && version !~ /\./) version = version ".04"
      announce(family "-" version)
    }' <<< "$announcements")
  if [[ -n "$announced" ]]; then
    images+=$'\n'"$announced"
    # Do not infer aliases from the spelling alone: the generic and explicit
    # Visual Studio labels can name different images. A shared, nonempty
    # image README link confirms that a Windows announcement covers both.
    aliases=$(LABELS="$windows_labels" awk -F'\t' '
      BEGIN { labels = "^(" ENVIRON["LABELS"] ")$" }
      $1 ~ labels && $3 != "" && $3 !~ /\/issues\// { readme[$1] = $3 }
      $1 == "announced" && !($2 in announcement) { announcement[$2] = $3 }
      END {
        for (label in readme) {
          generic = label
          sub(/-vs[0-9]+$/, "", generic)
          if (generic != label && generic in readme && announcement[generic] != "" &&
              readme[generic] == readme[label])
            print "announced\t" label "\t" announcement[generic]
        }
      }' <<< "$images")
    if [[ -n "$aliases" ]]; then
      images+=$'\n'"$aliases"
    fi
  fi
  images_read=1
}

# Prints the status of runner label $1 in $images: ga, beta, deprecated,
# announced (to be deprecated or retired), or removed (not in the table).
image_status() {
  local label="$1"
  LABEL="$label" awk -F'\t' '
    $1 == ENVIRON["LABEL"] { s[$2] = 1 }
    $1 == "announced" && $2 == ENVIRON["LABEL"] { s["announced"] = 1 }
    END {
      if (s["deprecated"]) print "deprecated"
      else if (!s["ga"] && !s["beta"]) print "removed"
      else if (s["announced"]) print "announced"
      else if (s["ga"]) print "ga"
      else print "beta"
    }' <<< "$images"
}

# Prints the link for runner label $1: the announcement of its deprecation or
# retirement, or the README of its image, or the table.
image_link() {
  local label="$1" link
  link=$(LABEL="$label" awk -F'\t' '
    $1 == ENVIRON["LABEL"] && $2 == "deprecated" && $3 ~ /\/issues\// { deprecated = $3 }
    $1 == "announced" && $2 == ENVIRON["LABEL"] && announced == "" { announced = $3 }
    $1 == ENVIRON["LABEL"] && $3 != "" && $3 !~ /\/issues\// && readme == "" { readme = $3 }
    END { print (deprecated != "" ? deprecated : announced != "" ? announced : readme) }' <<< "$images")
  printf '%s\n' "${link:-$images_url}"
}

# Prints why a label of status $1 is dropped, as the change list names it.
drop_reason() {
  local status="$1"
  case "$status" in
    announced) echo "deprecation announced" ;;
    *) echo "$status" ;;
  esac
}

# Prints status $1 as the error messages name it.
status_text() {
  local status="$1"
  case "$status" in
    announced) echo "to be deprecated" ;;
    removed) echo "no longer hosted" ;;
    *) echo "$status" ;;
  esac
}

# Updates the runner labels that match the regular expression $2 in the list
# $1 of the copy $next, and adds the changes to image_entries:
#  * adds each generally available label of the table that is newer than the
#    newest one listed, in version order: before the first newer label of the
#    list, or after its last item
#  * then drops each label that was listed and is deprecated, announced or
#    removed, unless that leaves the list empty
# Leaves out the changes that a maintainer has rejected.
# Sets list_done=1 when it ends without a failure.
update_images() {
  local key="$1" pattern="$2"
  local items listed newest_listed remaining label status n width
  local item_n item_width item version available

  items=$(list_items "$next" "$key")
  listed=$(cut -f3 <<< "$items")
  newest_listed=$(awk -F- '{ print $2 }' <<< "$listed" | newest)
  remaining=$(grep -c '' <<< "$listed")
  available=$(PATTERN="^(${pattern})\$" awk -F'\t' '
    $2 == "ga" && $1 ~ ENVIRON["PATTERN"] { print $1 }' <<< "$images" | sort -u -V)

  while read -r label; do
    [[ -n "$label" ]] || continue
    version="${label#*-}"
    if [[ "$(image_status "$label")" != ga ]] || ! is_newer "$version" "$newest_listed"; then
      continue
    fi
    if is_rejected "add ${label}"; then
      continue
    fi
    items=$(list_items "$next" "$key")
    n=""
    while IFS=$'\t' read -r item_n item_width item _; do
      width="$item_width"
      if [[ "$item" =~ ^(${pattern})$ ]] && is_newer "${item#*-}" "$version"; then
        n="$item_n"
        break
      fi
      n=$((item_n + 1))
    done <<< "$items"
    edit_line insert "$n" "" "$(item_line "$width" "$label" "")" || return 0
    remaining=$((remaining + 1))
    image_entries+=("- add ${label}: $(image_link "$label")")
  done <<< "$available"

  while read -r label; do
    status=$(image_status "$label")
    if [[ "$status" != deprecated && "$status" != announced && "$status" != removed ]]; then
      continue
    fi
    if is_rejected "drop ${label} ($(drop_reason "$status"))"; then
      continue
    fi
    if [[ "$remaining" -le 1 ]]; then
      echo "::error::${label} is $(status_text "$status") ($(image_link "$label")), but dropping it would leave the ${key} list empty, and there is no newer image to add: change ${matrix} by hand"
      return 0
    fi
    items=$(list_items "$next" "$key")
    n=$(LABEL="$label" awk -F'\t' '$3 == ENVIRON["LABEL"] { print $1; exit }' <<< "$items")
    edit_line delete "$n" "$(line_of "$n")" "" || return 0
    remaining=$((remaining - 1))
    image_entries+=("- drop ${label} ($(drop_reason "$status")): $(image_link "$label")")
  done <<< "$listed"
  list_done=1
}

# Reports each runner label that a workflow names itself, in the values of
# "runs-on" and "os" (a label, a list or an expression; yq leaves out the
# comments), and that is deprecated, announced or removed: those jobs need a
# change by hand. Sets fixed_failed=1 then, or when a workflow cannot be read.
check_fixed_jobs() {
  local path file fixed label status
  for path in "$root"/.github/workflows/*.yml; do
    file="${path#"$root"/}"
    if ! fixed=$(yq -o=json -I=0 '.' "$path" | jq -r --arg labels "^(${runner_labels})\$" '
         [.jobs | .. | objects | .["runs-on"], .os | .. | strings
          | splits("[^A-Za-z0-9.-]+") | select(test($labels))] | unique[]'); then
      echo "::error file=${file}::could not read the runners of ${file}"
      fixed_failed=1
      continue
    fi
    while read -r label; do
      [[ -n "$label" ]] || continue
      status=$(image_status "$label")
      if [[ "$status" == deprecated || "$status" == announced || "$status" == removed ]]; then
        echo "::error file=${file}::a job of ${file} runs on ${label}, which is $(status_text "$status") ($(image_link "$label")): change it by hand"
        fixed_failed=1
      fi
    done <<< "$fixed"
  done
}

# Reports the deprecated, announced and removed images of the Windows runner
# list without changing it. Moving a Windows build to another image also
# changes its toolchain, so retirement requires a manual matrix change, just as
# it does for the fixed workflow jobs above. Sets fixed_failed=1 then.
check_windows_jobs() {
  local items label status
  items=$(list_items "$work/stage.$stage" "$windows_key")
  while read -r label; do
    status=$(image_status "$label")
    if [[ "$status" == deprecated || "$status" == announced || "$status" == removed ]]; then
      echo "::error file=${matrix}::the ${windows_key} list names ${label}, which is $(status_text "$status") ($(image_link "$label")): change it by hand"
      fixed_failed=1
    fi
  done < <(cut -f3 <<< "$items")
}

for key in "$nginx_key" "$os_key" "$windows_key"; do
  check_layout "$key" || exit 1
done

entries=()
failed=0

nginx_entries=()
nginx_done=0
update_nginx
if [[ "$nginx_done" -ne 1 ]]; then
  echo "::error::the nginx versions stay as they are"
  failed=1
elif [[ "${#nginx_entries[@]}" -gt 0 ]]; then
  stage=$copies
  entries+=("${nginx_entries[@]}")
fi

images=""
images_read=0
read_images
list_done=0
image_entries=()
if [[ "$images_read" -eq 1 ]]; then
  new_copy
  update_images "$os_key" 'ubuntu-[0-9]+\.04'
fi
if [[ "$list_done" -ne 1 ]]; then
  echo "::error::the Ubuntu images stay as they are"
  failed=1
elif [[ "${#image_entries[@]}" -gt 0 ]]; then
  stage=$copies
  entries+=("${image_entries[@]}")
else
  echo "Ubuntu: the ${os_key} list holds the images that GitHub hosts"
fi
fixed_failed=0
if [[ "$images_read" -eq 1 ]]; then
  check_fixed_jobs
  check_windows_jobs
fi
if [[ "$fixed_failed" -ne 0 ]]; then
  failed=1
fi

# test-matrix.yml first, then the list: update-pinned-versions.yml commits
# nothing without a list.
if [[ "${#entries[@]}" -gt 0 ]]; then
  # The staged update must still satisfy CI invariants before publication.
  bash "$root/.github/scripts/validate-test-matrix.sh" "$work/stage.$stage" || exit 1
  cp "$work/stage.$stage" "$root/$matrix"
  printf '%s\n' "${entries[@]}" > "$changes.part"
  mv "$changes.part" "$changes"
fi

exit "$failed"
