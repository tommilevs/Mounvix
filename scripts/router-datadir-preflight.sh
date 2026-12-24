#!/bin/sh
# Read-only DataDir gate for Entware deployment. The caller supplies the fixed
# production paths; explicit arguments also allow isolated synthetic tests.
set -eu
export LC_ALL=C
[ "$#" -eq 4 ] || exit 2
data=$1
config=$2
mountinfo=$3
storage=$4

fail() { printf '%s\n' "DataDir preflight refused: $1" >&2; exit 2; }

# Only Mounvix-owned paths below the Entware storage root are eligible.
# Check spelling with string operations only; do not resolve/stat any data or
# config path until mountinfo has excluded protected mounts on those paths.
for path in "$storage" "$data" "$config"; do
    case "$path" in /*) ;; *) fail 'nonabsolute path' ;; esac
    case "$path" in *[!A-Za-z0-9._/-]*|/|*/|*//*|*/./*|*/.|*/../*|*/..) fail 'unsupported or noncanonical path spelling' ;; esac
done
case "$data" in "$storage"/var/mounvix/*) ;; *) fail 'outside Mounvix storage' ;; esac
case "$config" in "$storage"/*) ;; *) fail 'config outside Entware storage' ;; esac
[ -r "$mountinfo" ] || fail 'mountinfo unavailable'

# mountinfo field 5 is the escaped mountpoint. Since storage, data and config
# have canonical ASCII spelling without escapes, exact matches and slash-
# delimited prefixes detect nested mountpoints with escaped whitespace too.
# Require one storage mount; reject any mount on either path below it and all
# descendants of DataDir, including same-filesystem bind mountpoints.
if ! awk -v root="$storage" -v data="$data" -v config="$config" '
    NF < 10 { bad=1; next }
    $5 == root { count++; if ($4 != "/") bad=1; next }
    index($5, root "/")==1 &&
        ($5==data || index(data,$5 "/")==1 || index($5,data "/")==1 ||
         $5==config || index(config,$5 "/")==1) { bad=1 }
    END { exit !(count==1 && !bad) }
' "$mountinfo"; then
    fail 'storage mount missing, ambiguous or nested'
fi

# lstat each lexical prefix before following the next component. Check every
# path this way before canonical resolution or opening the config; this is a
# snapshot guard, not a mount lease or protection against concurrent changes.
for path in "$storage" "$data" "$config"; do
    remaining=$path
    remaining="${remaining#/}"
    prefix=
    while [ -n "$remaining" ]; do
        component="${remaining%%/*}"
        prefix=$prefix/$component
        [ ! -L "$prefix" ] || fail 'symlink path component'
        case "$remaining" in */*) remaining="${remaining#*/}" ;; *) remaining= ;; esac
    done
done
for path in "$storage" "$data" "$config"; do
    canonical=$(readlink -f "$path" 2>/dev/null) || fail 'cannot resolve path'
    [ "$canonical" = "$path" ] || fail 'noncanonical or symlink path'
done
[ -d "$data" ] && [ -f "$config" ] && [ -s "$config" ] || fail 'missing directory or config'

# Go's json.Unmarshal accepts case-insensitive struct keys and duplicate
# keys; reject ambiguity instead of selecting jq's final object value.
# In jq --stream, each leaf is [path,value], and a root container closes with
# [path] where path has length 1. Count root documents and all data_dir leaves,
# including values below a non-string data_dir container. Never print config.
if ! jq -ne --stream --arg expected "$data" '
  reduce inputs as $e ({docs:0, seen:0, exact:0};
    if (($e|length)==1 and ($e[0]|length)==1) or
       (($e|length)==2 and ($e[0]|length)==0)
    then .docs += 1 else . end |
    if ($e|length)==2 and ($e[0]|length)>0 and
       ($e[0][0]|type)=="string" and
       ($e[0][0]|ascii_downcase)=="data_dir"
    then .seen += 1 |
      if ($e[0]|length)==1 and $e[0][0]=="data_dir" and
         ($e[1]|type)=="string" and $e[1]==$expected
      then .exact += 1 else . end
    else . end)
  | .docs==1 and .seen==1 and .exact==1
' "$config" >/dev/null 2>&1; then
    fail 'config does not specify one exact unambiguous data_dir'
fi
