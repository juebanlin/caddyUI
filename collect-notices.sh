#!/bin/sh
# Preserve upstream license and attribution files, including transitive dependencies.
# The build cache may also contain modules not linked into the final binaries.
set -eu
cd "$1"
mkdir -p "$2"
find . -type f \( -iname 'license' -o -iname 'license.*' -o -iname 'license-*' -o -iname 'licence*' -o -iname 'notice' -o -iname 'notice.txt' -o -iname 'notice.md' -o -iname 'copying*' -o -iname 'copyright' \) \
    -exec sh -ec '
        dest=$1; shift
        for file do
            mkdir -p "$dest/${file%/*}"
            cp "$file" "$dest/$file"
        done
    ' sh "$2" {} +
test -n "$(find "$2" -type f -print | head -n 1)"
