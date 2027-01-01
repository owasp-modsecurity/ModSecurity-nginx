#!/usr/bin/env bash
# Checks the lists of a test matrix file (.github/test-matrix.yml): its header
# says what each list may hold. test.yml runs this before it builds, and
# update-test-matrix.sh before and after it edits the file. The nginx_version
# forms are those that resolve-nginx-ref.sh accepts: change both together.
# Names every problem in an error annotation, and exits 1 if there is one.
# Needs yq and jq.
set -Eeuo pipefail

if [[ "$#" -ne 1 ]]; then
  echo "usage: $0 <matrix.yml>" >&2
  exit 1
fi
file="$1"

# YAML allows a key only once, but yq may pass on both lists, and jq then reads
# only the last one. The file itself must name each key once, at the start of a
# line, which "{os: [...], os: [...]}" does not.
written=$(sed -nE "s/^[\"']?([A-Za-z0-9_-]+)[\"']? *:([[:space:]].*)?\$/\1/p" "$file" | sort)
repeated=$(uniq -d <<< "$written")
if [[ -n "$repeated" ]]; then
  echo "::error file=${file}::Invalid matrix: more than one list for ${repeated//$'\n'/, }"
  exit 1
fi

if ! json=$(yq -o=json -I=0 '.' "$file"); then
  echo "::error file=${file}::Invalid matrix: the file could not be parsed"
  exit 1
fi
# -s: yq prints nothing for an empty file, and one value per YAML document.
# \z, not $: $ also matches before a line feed at the end of an entry
if ! problems=$(jq -rs --arg written "$written" '
    def windows: "^windows-[0-9]{4}(-vs[0-9]{4})?\\z";
    def lists: {
      os: ["^ubuntu-[0-9]+\\.04\\z", "ubuntu-NN.04"],
      windows_os: [windows, "windows-YYYY or windows-YYYY-vsYYYY"],
      windows_experimental: [windows, "windows-YYYY or windows-YYYY-vsYYYY"],
      nginx_version: ["^(master|[0-9]+\\.[0-9]+\\.x|release-[0-9]+\\.[0-9]+\\.[0-9]+)\\z",
                      "master, X.Y.x or release-X.Y.Z"]
    };
    def check($key; $pattern; $forms):
      if length == 0 and $key != "windows_experimental" then "\($key) is empty: it needs at least one entry"
      elif type != "array" then "\($key) is not a list (an empty one is [])"
      else
        (.[] | select(type != "string" or (test($pattern) | not))
          | "\($key) does not accept \(tojson): use \($forms)"),
        (group_by(.)[] | select(length > 1) | "\($key) lists \(.[0] | tojson) more than once")
      end;
    if length != 1 or (.[0] | type) != "object" then "the file is not one mapping of lists"
    else
      .[0] | . as $matrix
      | ((keys - (lists | keys))[] | "unknown key \(.)"),
        ((keys - ($written / "\n"))[] | "\(.) does not start a line of its own"),
        (lists | to_entries[] | .key as $key | .value as [$pattern, $forms]
          | if $matrix | has($key) then $matrix[$key] | check($key; $pattern; $forms)
            else "\($key) is missing" end),
        (if ($matrix.windows_os | type) == "array" and ($matrix.windows_experimental | type) == "array" then
          ($matrix.windows_experimental - $matrix.windows_os)[]
          | "windows_experimental names \(tojson), which windows_os does not list"
         else empty end)
    end' <<< "$json"); then
  echo "::error file=${file}::Invalid matrix: the lists could not be checked"
  exit 1
fi
if [[ -n "$problems" ]]; then
  while read -r problem; do
    echo "::error file=${file}::Invalid matrix: ${problem}"
  done <<< "$problems"
  exit 1
fi
