#!/bin/bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0
umask 022

repository=https://github.com/Pitus660/RaspAP-Plugin-NetworkScanner.git
runtime=/usr/local/share/raspap-network-scanner
root_files=(NetworkScanner.php manifest.json libexec/scanner.py templates/main.php)

if [[ $EUID -ne 0 ]]; then
    echo 'The updater must run as root.' >&2
    exit 1
fi

install -d -o root -g root -m 0755 "$runtime"
exec 9>"$runtime/.update.lock"
if ! flock -n 9; then
    echo 'An installation or update is already running.' >&2
    exit 1
fi

staging=$(mktemp -d "$runtime/.staging.XXXXXX")
generation=''
cleanup() {
    rm -rf -- "$staging"
    if [[ -n $generation && ! $runtime/current -ef $generation ]]; then rm -rf -- "$generation"; fi
}
trap cleanup EXIT

read_version() {
    sed -nE 's/^[[:space:]]*"version"[[:space:]]*:[[:space:]]*"v?((0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*))"[[:space:]]*,?[[:space:]]*$/\1/p' "$1"
}

if [[ $# -eq 0 ]]; then
    source_dir=$staging/source
    if ! timeout --kill-after=1s 16s git -C "$staging" -c core.hooksPath=/dev/null -c http.followRedirects=false \
        clone --quiet --depth 1 --no-tags --branch main -- "$repository" "$source_dir"; then
        echo 'Could not download the plugin from GitHub.' >&2
        exit 1
    fi
elif [[ $# -eq 2 && $1 == --install-local ]]; then
    # This mode is only used by the root-run installer. The sudoers entry allows zero arguments.
    source_dir=$(realpath -- "$2")
else
    exit 2
fi

for file in "${root_files[@]}"; do
    if [[ ! -f $source_dir/$file || $(realpath -- "$source_dir/$file") != "$source_dir/$file" ]]; then
        printf 'The plugin is missing a regular runtime file: %s\n' "$file" >&2
        exit 1
    fi
done

version=$(read_version "$source_dir/manifest.json")
version_pattern='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
if [[ ! $version =~ $version_pattern ]]; then
    echo 'The plugin manifest does not contain a valid release version.' >&2
    exit 1
fi
if [[ $# -eq 0 ]]; then
    installed=$(read_version "$runtime/current/manifest.json")
    if [[ ! $installed =~ $version_pattern ]]; then
        echo 'The installed release version could not be verified.' >&2
        exit 1
    fi
    if [[ $version == "$installed" || $(printf '%s\n' "$version" "$installed" | sort -V | tail -n 1) != "$version" ]]; then
        printf 'No newer version is available. Installed version: %s.\n' "$installed"
        exit 0
    fi
fi

generation=$(mktemp -d "$runtime/version-$version.XXXXXX")
chmod 0755 "$generation"
for file in "${root_files[@]}"; do
    install -D -o root -g root -m 0644 "$source_dir/$file" "$generation/$file"
done
ln -s -- "$generation" "$staging/current"
mv -fT -- "$staging/current" "$runtime/current"
printf 'Network Scanner %s installed.\n' "$version"
