#!/usr/bin/env bash
# =============================================================================
#  caine_python_recovery.sh
#  Forensically-sound recovery of deleted Python artefacts with The Sleuth Kit
#
#  Recovers deleted .py .pyw .pyc .pyo .pyi .ipynb files (any letter case) from
#  a raw block device or a raw image (.dd/.img/.raw), screens out TRIM-zeroed
#  results, validates notebooks, builds a MACB timeline + SHA-256 manifests, and
#  carves Python-looking source fragments from unallocated space (ASCII/UTF-8
#  and UTF-16LE) by streaming, without writing a full raw copy unless asked.
#
#  The source is only ever READ. Every output goes to a new, timestamped run
#  directory on the destination volume, so earlier runs are never overwritten.
#
#  Usage:  sudo ./caine_python_recovery.sh [-s SOURCE] [-d DEST] [options]
#          ./caine_python_recovery.sh -h
#
#  Requires: bash >= 4.4, The Sleuth Kit (fls icat blkls fsstat mmls),
#            binutils strings, coreutils, util-linux (findmnt lsblk blockdev).
#  Optional: python3 (notebook JSON validation), mactime (sorted MACB timeline).
# =============================================================================

# --- Bash version gate (must run before anything uses bash 4.4 features) -----
if (( BASH_VERSINFO[0] < 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] < 4) )); then
    echo "This script needs bash >= 4.4 (found ${BASH_VERSION})." >&2
    exit 1
fi

# -E: ERR trap is inherited by functions/subshells. -e/-u/pipefail: fail fast.
# Expected non-zero exits (grep "no match", icat on a dead inode, blkls on a
# damaged volume) are handled explicitly with if/||/grep_ok, never ignored.
set -Eeuo pipefail
shopt -s nocasematch            # .PY / .IpYnB etc. match the extension tests
export LC_ALL=C                 # byte-wise, locale-independent tool behaviour
export TZ=UTC                   # every timestamp in the reports is UTC
umask 027

readonly VERSION="2.0.0"
readonly US=$'\x1f'             # ASCII unit separator: field delimiter that
                                # cannot appear in normal file names and does
                                # not collapse like tab/space under IFS
readonly PY_EXT_RE='\.(py|pyw|pyc|pyo|pyi|ipynb)$'   # case-insensitive via nocasematch
readonly TEXT_EXT_RE='\.(py|pyw|pyi|ipynb)$'         # source/text types (no NULs expected)

# Python source fragment signatures for unallocated-space carving (ERE, case-
# sensitive on purpose: Python keywords are lower-case). Tightened from the
# original to cut false positives such as prose containing "from " or "return ".
readonly PY_FRAG_RE='(^|[[:space:]])(import [A-Za-z_][A-Za-z0-9_.]*|from [A-Za-z_.][A-Za-z0-9_.]* import |def [A-Za-z_][A-Za-z0-9_]*[[:space:]]*\(|async def [A-Za-z_]|class [A-Za-z_][A-Za-z0-9_]*[[:space:]]*[(:]|if __name__[[:space:]]*==|#![^[:space:]]*python|"cell_type": *"code")'

# --- Defaults (overridable from the command line) ----------------------------
SOURCE="/dev/nvme1n1p1"
DEST="/media/caine/2TB-Main/Python-Recovery"
OFFSET=0                        # file system start, in sectors (images with a partition table)
KEEP_UNALLOC=0                  # --keep-unallocated: also write unallocated.bin
NO_CARVE=0                      # --no-carve: skip the unallocated-space step entirely
SET_RO=0                        # --setro: set the kernel read-only flag on a block device
HASH_SOURCE=0                   # --hash-source: SHA-256 the whole source before and after
MAX_FILE_BYTES=$(( 512 * 1024 * 1024 ))   # skip entries whose metadata claims more than this

# --- Helpers -----------------------------------------------------------------
ts()   { date -u '+%Y-%m-%dT%H:%M:%SZ'; }
log()  { printf '[%s] %s\n' "$(ts)" "$*"; }
warn() { printf '[%s] WARNING: %s\n' "$(ts)" "$*" >&2; }
die()  { printf '[%s] ERROR: %s\n' "$(ts)" "$*" >&2; exit 1; }

# grep that treats "no lines matched" (exit 1) as success, but still fails on
# real errors (exit >= 2). Safe under set -e and inside pipefail pipelines.
grep_ok() { grep "$@" || [[ $? -eq 1 ]]; }

# Quote one CSV field (RFC 4180): wrap in quotes, double any embedded quote.
csv_field() { local s=${1//\"/\"\"}; printf '"%s"' "$s"; }
csv_row() {
    local first=1 f
    for f in "$@"; do
        (( first )) || printf ','
        csv_field "$f"; first=0
    done
    printf '\n'
}

# Epoch seconds -> ISO-8601 UTC using the bash builtin (no fork per field).
# 0 or non-numeric (TSK's "not set") -> empty string. Fractions are dropped.
iso_ts() {
    local t=${1%%.*}
    if [[ $t =~ ^[0-9]+$ ]] && (( t > 0 )); then
        printf '%(%Y-%m-%dT%H:%M:%SZ)T' "$t"
    fi
}

usage() {
    cat <<EOF
caine_python_recovery.sh v${VERSION} - deleted Python file recovery (Sleuth Kit)

Usage: sudo $0 [-s SOURCE] [-d DEST] [options]

  -s, --source PATH        Block device or raw image (.dd/.img/.raw)
                           (default: ${SOURCE})
  -d, --dest DIR           Output root on a separate, mounted volume
                           (default: ${DEST})
  -o, --offset SECTORS     File system start sector inside the source
                           (needed for whole-disk images; see mmls) (default: 0)
      --keep-unallocated   Also save the raw unallocated stream (unallocated.bin)
      --no-carve           Skip unallocated-space fragment carving
      --setro              Set the kernel read-only flag on a block-device source
      --hash-source        SHA-256 the entire source before and after (slow)
      --max-file-size N    Skip entries whose metadata size exceeds N bytes
                           (default: ${MAX_FILE_BYTES})
  -h, --help               Show this help

A new run directory DEST/run_<UTC timestamp>/ is created for every run.
EOF
}

# --- Argument parsing ----------------------------------------------------------
ORIG_ARGS="$*"                  # kept for the run log (the loop below shifts them away)
need_arg() { [[ $# -ge 2 && -n $2 ]] || die "Option $1 needs a value (see -h)."; }
while (( $# )); do
    case $1 in
        -s|--source)        need_arg "$@"; SOURCE=$2; shift 2 ;;
        -d|--dest)          need_arg "$@"; DEST=$2;   shift 2 ;;
        -o|--offset)        need_arg "$@"; OFFSET=$2; shift 2 ;;
        --max-file-size)    need_arg "$@"; MAX_FILE_BYTES=$2; shift 2 ;;
        --keep-unallocated) KEEP_UNALLOC=1; shift ;;
        --no-carve)         NO_CARVE=1; shift ;;
        --setro)            SET_RO=1; shift ;;
        --hash-source)      HASH_SOURCE=1; shift ;;
        -h|--help)          usage; exit 0 ;;
        *)                  usage >&2; die "Unknown option: $1" ;;
    esac
done
[[ $OFFSET =~ ^[0-9]+$ ]]         || die "--offset must be a whole number of sectors."
[[ $MAX_FILE_BYTES =~ ^[0-9]+$ ]] || die "--max-file-size must be a number of bytes."
(( KEEP_UNALLOC && NO_CARVE )) && die "--keep-unallocated and --no-carve are mutually exclusive."

echo "=========================================="
echo " CAINE PYTHON FILE RECOVERY v${VERSION}"
echo "=========================================="

# --- Tool checks ---------------------------------------------------------------
for tool in fls icat blkls fsstat mmls strings sha256sum cmp stat df findmnt awk tee mkfifo; do
    command -v "$tool" >/dev/null 2>&1 || die "Missing required tool: $tool"
done
HAVE_PY=0;      command -v python3 >/dev/null 2>&1 && HAVE_PY=1
HAVE_MACTIME=0; command -v mactime >/dev/null 2>&1 && HAVE_MACTIME=1

# --- Source validation -----------------------------------------------------------
[[ -e $SOURCE ]] || die "Source not found: $SOURCE"
SOURCE=$(readlink -f -- "$SOURCE")
if [[ -b $SOURCE ]]; then
    SRC_KIND="block"
    for tool in blockdev lsblk; do
        command -v "$tool" >/dev/null 2>&1 || die "Missing required tool: $tool"
    done
    [[ $EUID -eq 0 ]] || die "Reading a block device needs root. Run: sudo $0 $ORIG_ARGS"
    SRC_BYTES=$(blockdev --getsize64 "$SOURCE")
elif [[ -f $SOURCE ]]; then
    SRC_KIND="image"
    [[ -r $SOURCE ]] || die "Image is not readable: $SOURCE"
    if [[ ! $SOURCE =~ \.(dd|img|raw|bin|001)$ ]]; then
        warn "Unrecognised image extension. Only RAW images are supported here; E01/AFF must be converted or mounted (ewfmount/affuse) first."
    fi
    SRC_BYTES=$(stat -Lc %s -- "$SOURCE")
else
    die "Source is neither a block device nor a regular image file: $SOURCE"
fi
(( SRC_BYTES > 0 )) || die "Source reports a size of 0 bytes: $SOURCE"

# The source must not be mounted (a mounted file system changes underneath TSK
# and journal replay on mount alters evidence). lsblk also reports children
# and active swap ("[SWAP]"), which would be writing to the device.
if [[ $SRC_KIND == block ]]; then
    if findmnt -rn -S "$SOURCE" >/dev/null 2>&1 \
       || lsblk -nrpo MOUNTPOINT -- "$SOURCE" 2>/dev/null | grep -q '[^[:space:]]'; then
        lsblk -po NAME,FSTYPE,MOUNTPOINT -- "$SOURCE" >&2 || true
        die "Source (or a child of it) is mounted or in use as swap. Unmount it and re-run."
    fi
elif command -v losetup >/dev/null 2>&1; then
    while IFS= read -r loopdev; do
        [[ -n $loopdev ]] || continue
        if lsblk -nrpo MOUNTPOINT -- "$loopdev" 2>/dev/null | grep -q '[^[:space:]]'; then
            die "Image is attached as $loopdev and mounted. Unmount/detach it first."
        fi
    done < <(losetup -nO NAME -j "$SOURCE" 2>/dev/null || true)
fi

# --- Destination validation ---------------------------------------------------------
# Walk up to the nearest existing ancestor so we never "mkdir -p" onto the live
# system's RAM overlay when the evidence drive is simply not mounted.
anc=$DEST
while [[ ! -d $anc ]]; do anc=$(dirname -- "$anc"); done
# One column per call (mount paths may contain spaces); tail -n1 picks the
# top-most mount when several are stacked on the same directory.
mnt_field() { findmnt -nvo "$1" -T "$2" | tail -n1; }
DEST_MNT=$(mnt_field TARGET "$anc")
DEST_FSTYPE=$(mnt_field FSTYPE "$anc")
DEST_OPTS=$(mnt_field OPTIONS "$anc")
DEST_DEV=$(mnt_field SOURCE "$anc")
case $DEST_FSTYPE in
    overlay|tmpfs|ramfs|squashfs|aufs)
        die "DEST resolves to $DEST_MNT ($DEST_FSTYPE): the live system's RAM/overlay, not your recovery drive. Mount the drive first." ;;
esac
[[ ",$DEST_OPTS," == *",ro,"* ]] && die "Destination volume $DEST_MNT is mounted read-only."
[[ $DEST_MNT == "/" ]] && warn "DEST is on the root file system ($DEST_DEV). Make sure that is a separate drive from the evidence."

# Refuse to write onto the same physical disk as a block-device source.
disk_of() {
    local d=$1 t
    t=$(lsblk -ndo TYPE -- "$d" 2>/dev/null || true)
    if [[ $t == disk ]]; then printf '%s\n' "$d"; else lsblk -ndpo PKNAME -- "$d" 2>/dev/null || true; fi
}
if [[ $SRC_KIND == block && -b $DEST_DEV ]]; then
    src_disk=$(disk_of "$SOURCE"); dst_disk=$(disk_of "$DEST_DEV")
    if [[ -n $src_disk && $src_disk == "$dst_disk" ]]; then
        die "Destination ($DEST_DEV) is on the same physical disk as the source ($src_disk). Use a separate drive."
    fi
fi

# --- Run directory and logging ---------------------------------------------------------
RUN_ID=$(date -u '+%Y%m%dT%H%M%SZ')
RUN_DIR="$DEST/run_${RUN_ID}"
RECOVERED="$RUN_DIR/Recovered"
FRAGMENTS="$RUN_DIR/Fragments"
REPORTS="$RUN_DIR/Reports"
LOGS="$RUN_DIR/Logs"
[[ -e $RUN_DIR ]] && die "Run directory already exists: $RUN_DIR"
mkdir -p -- "$RECOVERED" "$FRAGMENTS" "$REPORTS" "$LOGS"

TMPD=$(mktemp -d "$RUN_DIR/.tmp.XXXXXX")
cleanup() { rm -rf -- "${TMPD:-/nonexistent}"; }
on_err()  {
    local rc=$? line=$1 cmd=$2
    printf '[%s] FATAL: line %s: "%s" exited %s\n' "$(ts)" "$line" "$cmd" "$rc" >&2
    exit "$rc"
}
trap cleanup EXIT
trap 'on_err "$LINENO" "$BASH_COMMAND"' ERR

# Mirror all console output into the run log (chain-of-custody record).
exec > >(tee -a "$LOGS/run.log") 2>&1

log "Run ID:        $RUN_ID"
log "Examiner:      ${SUDO_USER:-$(id -un)} (effective uid $EUID) on $(hostname)"
log "Command:       $0 $ORIG_ARGS"
log "Kernel:        $(uname -srm)"
log "TSK version:   $(fls -V 2>&1 | head -n1)"
log "Source:        $SOURCE ($SRC_KIND, $SRC_BYTES bytes, offset $OFFSET sectors)"
log "Destination:   $RUN_DIR (on $DEST_DEV, $DEST_FSTYPE)"

# --- Write protection ---------------------------------------------------------------
SRC_RO="n/a (image file)"
if [[ $SRC_KIND == block ]]; then
    if (( SET_RO )); then
        blockdev --setro "$SOURCE" && log "Kernel read-only flag set on $SOURCE."
    fi
    if [[ $(blockdev --getro "$SOURCE") == 1 ]]; then
        SRC_RO="yes (kernel RO flag)"
    else
        SRC_RO="NO - kernel RO flag not set; use a hardware write blocker or --setro"
        warn "Source is not flagged read-only. TSK only reads, but a write blocker or --setro is best practice."
    fi
fi
log "Source RO:     $SRC_RO"

SRC_HASH_PRE="not computed"; SRC_HASH_POST="not computed"
if (( HASH_SOURCE )); then
    log "Hashing source before processing (this reads the whole source)..."
    SRC_HASH_PRE=$(sha256sum -- "$SOURCE" | awk '{print $1}')
    log "Source SHA-256 (pre):  $SRC_HASH_PRE"
fi

# =============================================================================
echo; log "[1] Identifying file system..."
# fsstat -t prints TSK's own type name (ntfs, fat32, exfat, ext4 ...), which is
# exactly what -f expects. No blkid-to-TSK translation table to get wrong.
if ! FS_TYPE=$(fsstat -o "$OFFSET" -t "$SOURCE" 2>>"$LOGS/fsstat_errors.log"); then
    if mmls "$SOURCE" >"$REPORTS/mmls.txt" 2>>"$LOGS/mmls_errors.log"; then
        cat "$REPORTS/mmls.txt"
        die "No file system at offset $OFFSET but a partition table exists. Re-run with -o <Start sector> of the target partition (listed above)."
    fi
    die "Unsupported or unidentified file system at offset $OFFSET. No recovery attempted."
fi
FS_TYPE=$(printf '%s' "$FS_TYPE" | head -n1 | tr -d '[:space:]')
case $FS_TYPE in
    ntfs|fat12|fat16|fat32|exfat|ext2|ext3|ext4) ;;
    *) die "File system '$FS_TYPE' is outside this script's supported set (ntfs, fat*, exfat, ext2/3/4)." ;;
esac
tsk_types=$(fls -f list 2>&1 || true)
grep -qw -- "$FS_TYPE" <<<"$tsk_types" || die "This TSK build does not support '$FS_TYPE'."

TSK_ARGS=(-f "$FS_TYPE" -o "$OFFSET")      # passed to EVERY TSK command below
fsstat "${TSK_ARGS[@]}" "$SOURCE" >"$REPORTS/fsstat.txt" 2>>"$LOGS/fsstat_errors.log" \
    || warn "fsstat detail failed; see $LOGS/fsstat_errors.log"
BLOCK_SIZE=$(grep -m1 -E '^(Block|Cluster) Size:' "$REPORTS/fsstat.txt" | tr -dc '0-9' || true)
log "File system:   $FS_TYPE (block/cluster size: ${BLOCK_SIZE:-unknown})"

# =============================================================================
echo; log "[2] Listing deleted entries (bodyfile with MACB times)..."
# -m / : bodyfile output (MD5|name|meta|mode|uid|gid|size|atime|mtime|ctime|crtime)
# -d   : deleted entries only;  -r : recurse.
# A non-zero exit usually means a partly damaged volume: keep what was listed.
if ! fls "${TSK_ARGS[@]}" -r -d -m / "$SOURCE" \
        >"$REPORTS/deleted_entries.body" 2>"$LOGS/fls_errors.log"; then
    warn "fls exited non-zero (damaged metadata?). Continuing with partial listing; see $LOGS/fls_errors.log"
fi
log "Deleted entries listed: $(wc -l <"$REPORTS/deleted_entries.body")"

# Parse the bodyfile into US-delimited records. The name is rebuilt from the
# middle fields so names containing "|" survive (the last 9 fields are fixed).
# TSK suffixes are stripped and recorded:
#   " (deleted)"         deleted name
#   " (deleted-realloc)" name deleted AND its metadata now belongs to another file
#   " (\$FILE_NAME)"      NTFS $FILE_NAME-attribute times (vs \$STANDARD_INFORMATION)
awk -F'|' -v US="$US" '
NF >= 11 {
    n = NF; name = $2
    for (i = 3; i <= n - 9; i++) name = name "|" $i
    src = "SI"; realloc = 0; changed = 1
    while (changed) {
        changed = 0
        if (name ~ / \(deleted-realloc\)$/) { sub(/ \(deleted-realloc\)$/, "", name); realloc = 1; changed = 1 }
        if (name ~ / \(deleted\)$/)         { sub(/ \(deleted\)$/, "", name); changed = 1 }
        if (name ~ / \(\$FILE_NAME\)$/)     { sub(/ \(\$FILE_NAME\)$/, "", name); src = "FN"; changed = 1 }
    }
    gsub(US, " ", name)
    raw = $0; gsub(US, " ", raw)
    print $(n-8), $(n-7), $(n-6), $(n-5), $(n-4), $(n-3), $(n-2), $(n-1), $n, src, realloc, name, raw
}' OFS="$US" "$REPORTS/deleted_entries.body" >"$TMPD/deleted.us"

# Keep only Python extensions. [[ =~ ]] honours nocasematch, so upper/mixed
# case extensions (FAT 8.3 names are often upper case) are kept.
: >"$TMPD/python.us"; : >"$REPORTS/deleted_python_entries.body"
while IFS="$US" read -r inode mode uid gid size atime mtime ctime crtime src realloc name raw; do
    if [[ $name =~ $PY_EXT_RE ]]; then
        printf '%s\n' "$inode$US$mode$US$uid$US$gid$US$size$US$atime$US$mtime$US$ctime$US$crtime$US$src$US$realloc$US$name" >>"$TMPD/python.us"
        printf '%s\n' "$raw" >>"$REPORTS/deleted_python_entries.body"
    fi
done <"$TMPD/deleted.us"
PY_ENTRIES=$(wc -l <"$TMPD/python.us")
log "Deleted Python entries (incl. NTFS \$FILE_NAME duplicates): $PY_ENTRIES"

# =============================================================================
echo; log "[3] Extracting deleted Python files..."
declare -A STATUS=() OUTF=() SHA=() RBYTES=() NULS=() NBJSON=() CNT=()
TRIM_LOG="$REPORTS/trim_zeroed_unrecoverable.txt"
: >"$TRIM_LOG"
NB_VALID=0; NB_INVALID=0; NB_UNCHECKED=0

# Meta address formats: NTFS "inode-type-id" (12345-128-1, ADS 12345-128-5),
# ext2/3/4, FAT and exFAT a plain integer (12345).
readonly META_RE='^[0-9]+(-[0-9]+){0,2}$'

declare -A DATA_ADDR=()   # NTFS MFT entry number -> address of its data-bearing (SI) record

while IFS="$US" read -r inode mode uid gid size atime mtime ctime crtime src realloc name; do
    # NTFS $FILE_NAME rows carry a different address (e.g. 65-48-3 = attribute
    # type 48). icat on it would return the $FILE_NAME attribute, not the file,
    # so those rows are timeline-only; they inherit the SI record's outcome.
    [[ $src == FN ]] && continue
    DATA_ADDR[${inode%%-*}]=$inode
    [[ -n ${STATUS[$inode]+set} ]] && continue        # one extraction per meta address
    if   [[ ! $inode =~ $META_RE ]];   then STATUS[$inode]="BAD_META_ADDRESS";      continue
    elif [[ ${inode%%-*} =~ ^0+$ ]];   then STATUS[$inode]="NAME_ONLY_NO_METADATA"; continue
    elif [[ $realloc == 1 ]];          then STATUS[$inode]="META_REALLOCATED";      continue  # content now belongs to another file
    elif [[ $size =~ ^[0-9]+$ ]] && (( size > MAX_FILE_BYTES )); then
        STATUS[$inode]="SKIPPED_OVERSIZE"; continue
    fi

    base=${name##*/}
    safe=$(printf '%s' "$base" | tr -cd '[:alnum:]_.-')
    [[ -n $safe ]] || safe="recovered_python"
    out="$RECOVERED/${inode}_${safe:0:180}"

    if icat "${TSK_ARGS[@]}" -r "$SOURCE" "$inode" >"$out" 2>>"$LOGS/icat_errors.log"; then
        bytes=$(stat -c %s -- "$out")
        if (( bytes == 0 )); then
            # Typical for ext4: unlink zeroes the extent tree, so no data runs remain.
            rm -f -- "$out"; STATUS[$inode]="EMPTY_NO_DATA_RUNS"
        elif cmp -s -n "$bytes" -- "$out" /dev/zero; then
            # Directory entry survived but every data block reads back as 0x00
            # (NVMe/SSD TRIM + deterministic-zero-after-TRIM). Not recoverable.
            rm -f -- "$out"; STATUS[$inode]="TRIM_ZEROED_UNRECOVERABLE"
            printf '%s\t%s\t%s bytes\n' "$inode" "$name" "$bytes" >>"$TRIM_LOG"
        else
            OUTF[$inode]=$out
            RBYTES[$inode]=$bytes
            NULS[$inode]=$(tr -cd '\000' <"$out" | wc -c)
            STATUS[$inode]="RECOVERED"
            [[ $size =~ ^[0-9]+$ ]] && (( bytes < size )) && STATUS[$inode]="RECOVERED_SHORT"
            # NUL bytes in a text file mean some blocks were zeroed/overwritten.
            # (UTF-16 sources with a BOM legitimately contain NULs and are exempt.)
            bom=$(head -c 2 -- "$out" | od -An -tx1 | tr -d ' \n')
            if [[ $name =~ $TEXT_EXT_RE ]] && (( NULS[$inode] > 0 )) && [[ $bom != fffe && $bom != feff ]]; then
                STATUS[$inode]="${STATUS[$inode]}_CONTAINS_NULL"
            fi
            if [[ $name =~ \.ipynb$ ]]; then
                if (( ! HAVE_PY )); then
                    NBJSON[$inode]="NOT_CHECKED"; NB_UNCHECKED=$((NB_UNCHECKED + 1))
                elif python3 -I -m json.tool "$out" >/dev/null 2>>"$LOGS/ipynb_json_errors.log"; then
                    NBJSON[$inode]="VALID_JSON";   NB_VALID=$((NB_VALID + 1))
                else
                    NBJSON[$inode]="INVALID_JSON"; NB_INVALID=$((NB_INVALID + 1))
                fi
            fi
            log "Recovered: ${out#"$RUN_DIR"/} (${STATUS[$inode]}${NBJSON[$inode]:+, ${NBJSON[$inode]}})"
        fi
    else
        rm -f -- "$out"; STATUS[$inode]="ICAT_FAILED"
    fi
done <"$TMPD/python.us"

for st in "${STATUS[@]}"; do CNT[$st]=$(( ${CNT[$st]:-0} + 1 )); done

# =============================================================================
echo; log "[4] Hashing recovered files..."
# Relative paths so the manifest verifies wherever the case folder is copied:
#   cd Recovered && sha256sum -c ../Reports/python_sha256.txt
( cd "$RECOVERED" && find . -type f -print0 | sort -z | xargs -0 -r sha256sum ) >"$REPORTS/python_sha256.txt"
for inode in "${!OUTF[@]}"; do
    rel="./${OUTF[$inode]#"$RECOVERED"/}"
    SHA[$inode]=$(awk -v f="$rel" '{p=$0; sub(/^[0-9a-f]+  /, "", p); if (p == f) {print $1; exit}}' "$REPORTS/python_sha256.txt")
done
find "$RECOVERED" -type f -exec chmod 0444 {} +       # guard against accidental edits

# =============================================================================
echo; log "[5] Writing MACB timeline..."
TIMELINE="$REPORTS/python_timeline.csv"
csv_row entry_source meta_address status notebook_json original_path \
        size_bytes recovered_bytes nul_bytes mode uid gid \
        mtime_utc atime_utc ctime_utc crtime_utc \
        mtime_epoch atime_epoch ctime_epoch crtime_epoch \
        recovered_file sha256 >"$TIMELINE"
# One row per bodyfile entry: on NTFS both $STANDARD_INFORMATION (SI) and
# $FILE_NAME (FN) times are kept; SI/FN disagreement is a timestomping indicator.
while IFS="$US" read -r inode mode uid gid size atime mtime ctime crtime src realloc name; do
    key=$inode
    if [[ $src == FN ]]; then key=${DATA_ADDR[${inode%%-*}]:-$inode}; fi
    of=${OUTF[$key]:-}
    csv_row "$src" "$inode" "${STATUS[$key]:-NO_DATA_RECORD}" "${NBJSON[$key]:-}" "$name" \
            "$size" "${RBYTES[$key]:-}" "${NULS[$key]:-}" "$mode" "$uid" "$gid" \
            "$(iso_ts "$mtime")" "$(iso_ts "$atime")" "$(iso_ts "$ctime")" "$(iso_ts "$crtime")" \
            "$mtime" "$atime" "$ctime" "$crtime" \
            "${of:+${of#"$RUN_DIR"/}}" "${SHA[$key]:-}" >>"$TIMELINE"
done <"$TMPD/python.us"

# Chronologically sorted MACB event view from TSK's own mactime.
if (( HAVE_MACTIME )) && [[ -s $REPORTS/deleted_python_entries.body ]]; then
    mactime -b "$REPORTS/deleted_python_entries.body" -d -y -z UTC \
        >"$REPORTS/python_mactime.csv" 2>>"$LOGS/mactime_errors.log" \
        || warn "mactime failed; see $LOGS/mactime_errors.log"
fi

# =============================================================================
FRAG_ASCII="$FRAGMENTS/python_candidates_ascii.txt"
FRAG_UTF16="$FRAGMENTS/python_candidates_utf16le.txt"
CARVE_STATE="skipped (--no-carve)"
if (( ! NO_CARVE )); then
    echo; log "[6] Carving Python fragments from unallocated space (streamed)..."

    # Free-space check. The source size is an upper bound for unallocated data.
    AVAIL=$(df -B1 --output=avail -- "$RUN_DIR" | tail -n1 | tr -dc '0-9')
    MARGIN=$(( 1024 * 1024 * 1024 ))
    log "Source size $SRC_BYTES bytes; free on destination $AVAIL bytes."
    if (( KEEP_UNALLOC )); then
        (( AVAIL >= SRC_BYTES + MARGIN )) \
            || die "Not enough free space for --keep-unallocated: need up to $(( SRC_BYTES + MARGIN )) bytes, have $AVAIL. Free space or drop the flag (streaming mode writes only matches)."
    elif (( AVAIL < SRC_BYTES / 10 )); then
        warn "Free space is under 10% of the source size. Streaming writes only matching lines, but a text-heavy volume could still fill the drive."
    fi

    # One blkls read fans out through tee: to strings (ASCII/UTF-8) on the main
    # pipe and to strings -e l (UTF-16LE, common for Windows/NTFS) via a FIFO.
    # -t d records each hit's byte offset within the unallocated stream:
    #   unallocated unit = offset / block size  ->  blkcalc -u <unit> gives the
    #   original block address for istat/blkcat follow-up.
    FIFO="$TMPD/utf16.fifo"; mkfifo "$FIFO"
    ( strings -a -t d -n 8 -e l <"$FIFO" | grep_ok -E "$PY_FRAG_RE" >"$FRAG_UTF16" ) &
    UTF16_PID=$!

    TEE_EXTRA=()
    (( KEEP_UNALLOC )) && TEE_EXTRA=("$FRAGMENTS/unallocated.bin")

    set +e
    blkls "${TSK_ARGS[@]}" "$SOURCE" 2>"$LOGS/blkls_errors.log" \
        | tee "${TEE_EXTRA[@]}" "$FIFO" \
        | strings -a -t d -n 8 \
        | grep_ok -E "$PY_FRAG_RE" >"$FRAG_ASCII"
    PS=("${PIPESTATUS[@]}")
    wait "$UTF16_PID"; UTF16_RC=$?
    set -e

    CARVE_STATE="completed"
    (( PS[0] == 0 )) || { warn "blkls exited ${PS[0]} (read errors?); fragment results may be partial."; CARVE_STATE="partial (blkls rc=${PS[0]})"; }
    (( PS[1] == 0 && PS[2] == 0 && PS[3] == 0 )) || { warn "ASCII carving pipeline failed (tee/strings/grep rc: ${PS[1]}/${PS[2]}/${PS[3]})."; CARVE_STATE="failed"; }
    (( UTF16_RC == 0 )) || { warn "UTF-16LE carving pipeline failed (rc=$UTF16_RC)."; CARVE_STATE="failed"; }
    if (( KEEP_UNALLOC )) && [[ -f $FRAGMENTS/unallocated.bin ]]; then
        sha256sum -- "$FRAGMENTS/unallocated.bin" | sed "s#  $FRAGMENTS/#  #" >"$REPORTS/unallocated_sha256.txt"
    fi
fi
FRAG_A=0; FRAG_U=0
[[ -f $FRAG_ASCII ]] && FRAG_A=$(wc -l <"$FRAG_ASCII")
[[ -f $FRAG_UTF16 ]] && FRAG_U=$(wc -l <"$FRAG_UTF16")

# =============================================================================
if (( HASH_SOURCE )); then
    echo; log "Hashing source after processing..."
    SRC_HASH_POST=$(sha256sum -- "$SOURCE" | awk '{print $1}')
    log "Source SHA-256 (post): $SRC_HASH_POST"
    [[ $SRC_HASH_PRE == "$SRC_HASH_POST" ]] || warn "SOURCE HASH CHANGED DURING PROCESSING. Document this; the source was not write-protected or is failing."
fi

# =============================================================================
echo; log "[7] Generating summary..."
RECOVERED_FILES=$(find "$RECOVERED" -type f | wc -l)
{
    echo "CAINE PYTHON RECOVERY REPORT  (script v${VERSION})"
    echo "Run ID:               $RUN_ID"
    echo "Completed (UTC):      $(ts)"
    echo "Examiner:             ${SUDO_USER:-$(id -un)} on $(hostname)"
    echo "TSK version:          $(fls -V 2>&1 | head -n1)"
    echo "Source:               $SOURCE ($SRC_KIND, $SRC_BYTES bytes)"
    echo "FS offset (sectors):  $OFFSET"
    echo "File system:          $FS_TYPE (block size ${BLOCK_SIZE:-unknown})"
    echo "Source read-only:     $SRC_RO"
    echo "Source SHA-256 pre:   $SRC_HASH_PRE"
    echo "Source SHA-256 post:  $SRC_HASH_POST"
    echo
    echo "Deleted Python bodyfile entries:   $PY_ENTRIES"
    echo "Unique metadata addresses:         ${#STATUS[@]}"
    echo "Recovered files (non-zero data):   $RECOVERED_FILES"
    echo
    echo "Outcome by metadata address:"
    if (( ${#CNT[@]} )); then
        for st in "${!CNT[@]}"; do printf '  %-40s %s\n' "$st" "${CNT[$st]}"; done | sort
    else
        echo "  (none)"
    fi
    echo
    echo "Jupyter notebooks (.ipynb):  valid JSON $NB_VALID | corrupted/invalid JSON $NB_INVALID | not checked $NB_UNCHECKED"
    echo "TRIM-zeroed / unrecoverable: ${CNT[TRIM_ZEROED_UNRECOVERABLE]:-0} (listed in $(basename "$TRIM_LOG"))"
    echo
    echo "Unallocated carving:         $CARVE_STATE"
    echo "  ASCII/UTF-8 candidates:    $FRAG_A"
    echo "  UTF-16LE candidates:       $FRAG_U"
    echo
    echo "Status legend:"
    echo "  RECOVERED                  data extracted, not all zero"
    echo "  RECOVERED_SHORT            fewer bytes than the metadata size (partial)"
    echo "  *_CONTAINS_NULL            text file holds 0x00 bytes: some blocks zeroed/overwritten"
    echo "  TRIM_ZEROED_UNRECOVERABLE  entry intact but every data block reads as 0x00"
    echo "  EMPTY_NO_DATA_RUNS         metadata has no data runs (normal for deleted ext4 files)"
    echo "  META_REALLOCATED           metadata reused by another file; content would not be this file"
    echo "  NAME_ONLY_NO_METADATA      name survives with no metadata address"
    echo "  ICAT_FAILED / BAD_META_ADDRESS / SKIPPED_OVERSIZE  see Logs/"
    echo
    echo "Note: recovered content may still be partly overwritten; fragment matches are"
    echo "      leads in unallocated space, not complete-file recovery."
    echo "Output: $RUN_DIR"
} >"$REPORTS/summary.txt"

# Seal the reports: hash every report file (verify: cd Reports && sha256sum -c report_manifest.sha256).
( cd "$REPORTS" && find . -type f ! -name report_manifest.sha256 -print0 | sort -z | xargs -0 -r sha256sum ) \
    >"$REPORTS/report_manifest.sha256"

echo
echo "=========================================="
echo " RECOVERY SCAN FINISHED"
echo "=========================================="
cat "$REPORTS/summary.txt"
echo
echo "Recovered files: $RECOVERED"
echo "Fragments:       $FRAGMENTS"
echo "Reports:         $REPORTS"
echo "Logs:            $LOGS"