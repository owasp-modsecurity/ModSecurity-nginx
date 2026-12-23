#!/usr/bin/env bash
# Publish the changes of the update script named by $UPDATE. A successful
# check with no changes also withdraws an obsolete bot proposal. A failed
# check without changes leaves existing proposals alone; valid partial changes
# may still be published. An open proposal that holds commits of a maintainer
# stays as it is.
#
# With "rejected", writes the updates that a maintainer has rejected to the
# file instead, one per line as the title names them ("PCRE2 10.49"): every
# update that the description of a closed, unmerged proposal lists, unless
# this script has withdrawn it. The update script leaves these out.
#
# Needs git, gh, jq and the workflow environment.
# Usage: update-pinned-versions-pr.sh <changes file> <success|failure>
#        update-pinned-versions-pr.sh <rejected file> rejected
set -Eeuo pipefail

if [[ "$#" -ne 2 || ( "$2" != success && "$2" != failure && "$2" != rejected ) ]]; then
  echo "usage: $0 <changes file> <success|failure> | <rejected file> rejected" >&2
  exit 1
fi
list="$1"
outcome="$2"

# The sed commands that make the name of an update out of its list line, and
# out of the name what a later proposal for the same thing has in common
case "$UPDATE" in
  pinned-versions)
    name='s/^- \([A-Za-z0-9 ]*\) [0-9.]* → \([0-9.]*\) (https:.*$/\1 \2/p'
    # two OpenSSL series are pinned
    topic='s/^\(OpenSSL [0-9]*\)\..*/\1/;t;s/ [0-9.]*$//'
    ;;
  *) echo "::error::Unknown update ${UPDATE}"; exit 1 ;;
esac
withdrawn_marker="<!-- modsecurity-nginx-update:${UPDATE}:withdrawn -->"

# The calls below that can fail on their own (GitHub API, push)
# report it; any other failing command stops the step, named here.
trap 'echo "::error::Line ${LINENO}: \"${BASH_COMMAND}\" failed (exit status $?)"' ERR

# Prints the pull requests of state $1 (open or closed) from $BRANCH of this
# repository into $BASE, as a JSON array. Anyone can open a pull request from
# a branch of the same name in a fork, and "gh pr list --head" finds that one
# too: ask for the owner of the branch, and keep only this repository (an
# owner can have a fork of it under another name).
pull_requests() {
  local state="$1"
  gh api --method GET --paginate "repos/${GITHUB_REPOSITORY}/pulls" --jq '.[]' \
      -f head="${GITHUB_REPOSITORY%%/*}:${BRANCH}" -f base="$BASE" -f state="$state" \
      -f per_page=100 \
    | jq -cs --arg repo "$GITHUB_REPOSITORY" 'map(select(.head.repo.full_name == $repo))'
}

# Prints the names of the updates that the change list or the description of a
# pull request on standard input holds (GitHub saves an edited one with CRLF).
updates() { tr -d '\r' | sed -n "$name"; }
topics() { updates | sed "$topic" | LC_ALL=C sort; }

# Whether pull request $1, in JSON, is an open one of this workflow. Reads the
# REST author login: gh's GraphQL author can instead be named
# app/github-actions.
is_bot_proposal() {
  local json="$1"
  jq -e --arg repo "$GITHUB_REPOSITORY" --arg head "$BRANCH" --arg base "$BASE" '
      .state == "open" and .user.login == "github-actions[bot]" and
      .head.ref == $head and .base.ref == $base and
      .head.repo.full_name == $repo and .base.repo.full_name == $repo
    ' <<< "$json" > /dev/null
}

# Prints the commits of pull request $1 that this workflow has not made, such
# as a fix that a maintainer has added for an update.
other_commits() {
  local number="$1"
  gh api --paginate "repos/${GITHUB_REPOSITORY}/pulls/${number}/commits?per_page=100" \
    --jq '.[] | select(.author.login != "github-actions[bot]" or
                       .committer.login != "github-actions[bot]") | .sha'
}

if [[ "$outcome" == rejected ]]; then
  if ! closed=$(pull_requests closed); then
    echo "::error::Could not look up the closed pull requests for ${BRANCH}."
    exit 1
  fi
  # (in a variable: bash ignores the status of a process substitution)
  unmerged=$(jq -r '.[] | select(.merged_at == null) | .number' <<< "$closed")
  : > "$list.part"
  while read -r previous; do
    [[ -n "$previous" ]] || continue
    body=$(jq -r --argjson number "$previous" '.[] | select(.number == $number) | .body // ""' <<< "$closed")
    # A marker can survive a maintainer reopening and then rejecting the PR:
    # ask who closed it last, across all event pages. The API documents
    # created_at, but does not promise event order. Ambiguous or unknown
    # latest actors are treated as a rejection, including timestamp ties.
    if [[ "$body" == *"$withdrawn_marker"* ]]; then
      if ! events=$(gh api --paginate --slurp "repos/${GITHUB_REPOSITORY}/issues/${previous}/events?per_page=100"); then
        echo "::error::Could not read the close events of pull request #${previous}."
        exit 1
      fi
      automatic=$(jq -r '
          [.[][] | select(.event == "closed")] |
          if length == 0 or any(.[]; (.created_at | type) != "string") then false
          else (map(.created_at) | max) as $latest |
            all(.[] | select(.created_at == $latest); .actor.login == "github-actions[bot]")
          end
        ' <<< "$events")
      if [[ "$automatic" == true ]]; then
        continue
      fi
    fi
    updates <<< "$body" >> "$list.part"
  done <<< "$unmerged"
  sort -u "$list.part" > "$list"
  rm -f "$list.part"
  if [[ -s "$list" ]]; then
    echo "Rejected in closed pull requests:"
    cat "$list"
  fi
  exit 0
fi

if git diff --quiet; then
  if [[ "$outcome" != success ]]; then
    echo "No changes to publish; the failed update leaves existing pull requests alone"
    exit 0
  fi
  if ! open=$(pull_requests open); then
    echo "::error::Could not look up the open pull request for ${BRANCH}."
    exit 1
  fi
  pr=$(jq -r '.[0].number // empty' <<< "$open")
  if [[ -z "$pr" ]]; then
    echo "Nothing to update"
    exit 0
  fi
  # Recheck author, refs and repositories before closing.
  if ! current=$(gh api "repos/${GITHUB_REPOSITORY}/pulls/${pr}"); then
    echo "::error::Could not read pull request #${pr}: not withdrawing it."
    exit 1
  fi
  if ! is_bot_proposal "$current"; then
    echo "::notice::Pull request #${pr} is not an open ${UPDATE} update from github-actions[bot] for this repository and base: leaving it alone"
    exit 0
  fi
  if ! commits=$(other_commits "$pr"); then
    echo "::error::Could not list the commits of pull request #${pr}: not withdrawing it."
    exit 1
  fi
  if [[ -n "$commits" ]]; then
    echo "::notice::The ${UPDATE} update no longer differs from ${BASE}, but pull request #${pr} has commits of others (${commits//$'\n'/, }): leaving it alone"
    exit 0
  fi
  body="${RUNNER_TEMP}/withdrawn-body.md"
  jq -r '.body // ""' <<< "$current" > "$body"
  if ! grep -Fxq "$withdrawn_marker" "$body"; then
    printf '\n%s\n\nWithdrawn automatically: the %s update no longer differs from %s.\n' \
      "$withdrawn_marker" "$UPDATE" "$BASE" >> "$body"
  fi
  # State and marker belong in the same API update, so an automatically
  # withdrawn proposal cannot be mistaken for a maintainer's rejection.
  if ! gh api -X PATCH "repos/${GITHUB_REPOSITORY}/pulls/${pr}" \
       -f state=closed -F body=@"$body" --jq .html_url; then
    echo "::error::Could not withdraw obsolete pull request #${pr}."
    exit 1
  fi
  echo "Withdrew obsolete ${UPDATE} update #${pr}"
  exit 0
fi
git diff
if [[ ! -f "$list" ]]; then
  echo "::error::The update script wrote no change list: not committing."
  exit 1
fi

# the number of lines of the input that match the regular expression $1
count() {
  local pattern="$1"
  grep -cE "$pattern" || true
}
# the lines of the input, joined with ", "
join() { awk '{ printf "%s%s", (NR > 1 ? ", " : ""), $0 }'; }

# The title and description come from the change list, which the
# script writes after the files. Per update: the files it may
# change, the form of a list line, and what the changes hold and
# what the list says, which must match.
case "$UPDATE" in
  pinned-versions)
    files=(.github/scripts/resolve-nginx-ref.sh win32/docker/Dockerfile win32/README.md)
    form='^- [A-Za-z0-9 ]+ [0-9.]+ → [0-9.]+ \(https://github\.com/[^ ]+\)$'
    # one new SHA-256 line per update, or the README link of Conan, which has
    # no sum
    found="$(git diff -U0 | count '^\+((ARG )?[A-Z0-9_]+_SHA256="?[0-9a-f]{64}"?$| \* \[Conan package manager [0-9.]+\]\()') updates"
    listed="$(count '' < "$list") updates"
    # e.g. "ci: update the pinned versions to PCRE2 10.49, Git for Windows 2.57.0"
    title="ci: update the pinned versions to $(updates < "$list" | join)"
    intro="Newer releases of the pinned libraries and tools: the PCRE2, zlib and OpenSSL sources in \`.github/scripts/resolve-nginx-ref.sh\`, which the Windows jobs and the pinned Linux job build nginx with; the build tools and the prebuilt libModSecurity package of the Windows Docker image in \`win32/docker/Dockerfile\`; and the installer links in \`win32/README.md\` (\`win32-readme.yml\` installs the Conan version of its link):"
    notes="Each SHA-256 sum is the digest GitHub shows for the release asset; the workflow downloaded the asset and checked it against that digest. (The Conan link has no sum in the repository.)"
    # The bot never edits workflow files.
    if grep -q '^- libModSecurity ' "$list"; then
      notes+=" For the libModSecurity package, it also checked the build provenance attestation."$'\n\n'"**To do by hand:** raise \`LIBMODSECURITY_VERSION\` in \`.github/workflows/test.yml\` to the same release. The workflow cannot change that file, and the Windows jobs there would go on testing the older libModSecurity."
    fi
    checks="Quality Assurance and the path-specific win32-docker/win32-readme checks"
    ;;
  *)
    echo "::error::Unknown update ${UPDATE}."
    exit 1
    ;;
esac
malformed=$(grep -cvE "$form" "$list") || true
lines=$(grep -c '' "$list") || true
changed=$(git diff --name-only)
others=$(grep -cvxF -f <(printf '%s\n' "${files[@]}") <<< "$changed") || true
if [[ "$malformed" != 0 ]] || [[ "${lines:-0}" -eq 0 ]] || [[ "$found" != "$listed" ]] \
   || [[ "$others" != 0 ]]; then
  echo "::error::The change list (${lines:-no} lines, ${malformed:-?} malformed; ${listed}) does not match the changes (${found}; ${others:-?} other files): not committing."
  exit 1
fi

body="${RUNNER_TEMP}/body.md"
# "|| ...", not "if ! { ... } > file": bash does not negate the
# status of a group whose redirection fails
{
  echo "$intro"
  echo
  cat "$list"
  echo
  echo "$notes"
  echo
  echo "Opened by the [Update pinned versions](${GITHUB_SERVER_URL}/${GITHUB_REPOSITORY}/actions/runs/${GITHUB_RUN_ID}) workflow. GitHub holds the checks of a pull request opened by GitHub Actions (${checks}) until a maintainer selects **Approve workflows to run**. The workflow rewrites \`${BRANCH}\` when it finds more updates, but no longer once the branch has a commit of someone else."
  echo
  echo "Closing this pull request without merging it rejects every update in the list above: the workflow does not propose these again. To reject only some of them, first remove the others from the list."
} > "$body" || {
  echo "::error::Could not write the pull request description to ${body}."
  exit 1
}

if ! open=$(pull_requests open); then
  echo "::error::Could not look up the open pull request for ${BRANCH}."
  exit 1
fi
pr=$(jq -r '.[0].number // empty' <<< "$open")
if [[ -n "$pr" ]]; then
  if ! info=$(gh api "repos/${GITHUB_REPOSITORY}/pulls/${pr}"); then
    echo "::error::Could not read pull request #${pr}: not updating it."
    exit 1
  fi
  if ! is_bot_proposal "$info"; then
    echo "::error::Pull request #${pr} from ${BRANCH} is not from github-actions[bot]: refusing to overwrite it"
    exit 1
  fi
  if ! commits=$(other_commits "$pr"); then
    echo "::error::Could not list the commits of pull request #${pr}: not updating it."
    exit 1
  fi
  if [[ -n "$commits" ]]; then
    echo "::notice::Pull request #${pr} has commits of others (${commits//$'\n'/, }): leaving it alone"
    exit 0
  fi
  # an update whose check failed this time is missing in the list; one with a
  # newer version is not
  if [[ "$outcome" != success ]]; then
    proposed=$(jq -r '.body // ""' <<< "$info" | topics)
    current=$(topics < "$list")
    missing=$(LC_ALL=C comm -23 <(echo "$proposed") <(echo "$current"))
    if [[ -n "$missing" ]]; then
      echo "::notice::A check failed, and pull request #${pr} also proposes ${missing//$'\n'/, }: leaving it alone"
      exit 0
    fi
  fi
fi
git config user.name "github-actions[bot]"
git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
if ! git switch -c "$BRANCH" \
   || ! git commit -q -a -m "$title" -m "$(cat "$list")"; then
  echo "::error::Could not commit the update to ${BRANCH}."
  exit 1
fi

# Leave the branch, and its approved checks, alone when it already holds this
# update, also on an older base, unless GitHub reports a conflict. Overwrite an
# open proposal only while its head is the one checked above.
force=(--force)
if [[ -n "$pr" ]]; then
  force=("--force-with-lease=refs/heads/${BRANCH}:$(jq -r .head.sha <<< "$info")")
fi
if [[ -n "$pr" && "$(jq -r .mergeable <<< "$info")" != false ]] \
   && git fetch -q --depth=1 origin "refs/heads/${BRANCH}" 2> /dev/null \
   && git diff --quiet FETCH_HEAD HEAD -- "${files[@]}"; then
  echo "${BRANCH} already holds this update"
elif ! git push "${force[@]}" origin "HEAD:refs/heads/${BRANCH}"; then
  echo "::error::Could not push ${BRANCH}: no pull request opened or updated."
  exit 1
fi

if [[ -n "$pr" ]]; then
  if ! gh api -X PATCH "repos/${GITHUB_REPOSITORY}/pulls/${pr}" -f title="$title" -F body=@"$body" --jq .html_url; then
    echo "::error::Could not update the title and description of pull request #${pr}."
    exit 1
  fi
elif ! gh pr create --base "$BASE" --head "$BRANCH" --title "$title" --body-file "$body"; then
  echo "::error::Could not open the pull request for ${BRANCH}. Allow GitHub Actions to create pull requests in Settings > Actions > General."
  exit 1
fi
