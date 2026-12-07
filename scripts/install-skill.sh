#!/bin/sh
set -eu

skills_dir=$1
dist_dir=$2
platform=$3
project_dir=$(CDPATH= cd "$(dirname "$0")/.." && pwd)
destination="$skills_dir/sudo-helper"
work_dir="$skills_dir/.sudo-helper-install"

set -- "$dist_dir/sudo-helper" "$dist_dir/sudo-helper-server-linux-amd64" \
    "$dist_dir/sudo-helper-server-linux-arm64"
if [ "$platform" = Darwin ]; then
    set -- "$@" "$dist_dir/sudo-helper-touchid"
fi
for artifact in "$@"; do
    if [ ! -x "$artifact" ]; then
        printf 'Missing executable %s. Unpack the prebuilt files or run make build-skill.\n' "$artifact" >&2
        exit 1
    fi
done

mkdir -p "$skills_dir"
if ! mkdir "$work_dir"; then
    printf 'Could not reserve %s for installation.\n' "$work_dir" >&2
    exit 1
fi
staged="$work_dir/new"
previous="$work_dir/previous"

cleanup() {
    if { [ -e "$previous" ] || [ -L "$previous" ]; } &&
       [ ! -e "$destination" ] && [ ! -L "$destination" ]; then
        if ! mv "$previous" "$destination"; then
            printf 'The previous Skill is saved at %s.\n' "$previous" >&2
            return
        fi
    fi
    rm -rf "$work_dir"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

mkdir -p "$staged/bin"
cp -R "$project_dir/skills/sudo-helper/." "$staged/"
install -m 644 "$project_dir/LICENSE" "$staged/LICENSE"
install -m 755 "$@" "$staged/bin/"

if [ -e "$destination" ] || [ -L "$destination" ]; then
    mv "$destination" "$previous"
fi
mv "$staged" "$destination"
printf 'Installed sudo-helper Skill at %s\n' "$destination"
