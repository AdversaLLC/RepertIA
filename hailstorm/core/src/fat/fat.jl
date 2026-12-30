# FAT12/16/32 structures, read through a RegionHandle. Every read is bounds-checked: damaged
# fields give short reads or an error value, never an out-of-range access.

u16(b, i) = i + 1 <= length(b) ? UInt16(b[i]) | (UInt16(b[i+1]) << 8) : 0x0000
u32(b, i) = i + 3 <= length(b) ? UInt32(u16(b, i)) | (UInt32(u16(b, i + 2)) << 16) : 0x00000000

struct FatGeom
    bps::Int; spc::Int; reserved::Int; nfats::Int; root_entries::Int
    total_sectors::Int; fat_sectors::Int; root_cluster::Int
    kind::Int                    # 12, 16 or 32
    fat_off::Int; root_off::Int; root_len::Int; data_off::Int
    cluster_bytes::Int; clusters::Int
    volume_id::String
    sig_ok::Bool
end

ispow2int(x) = x > 0 && (x & (x - 1)) == 0

"""
    parse_boot(b::Vector{UInt8}) -> Union{FatGeom, String}

Returns the geometry, or a string saying why the sector is not a usable FAT boot sector.
"""
function parse_boot(b::Vector{UInt8})
    length(b) < 512 && return "boot sector shorter than 512 bytes"
    bps = Int(u16(b, 12)); spc = Int(b[14]); reserved = Int(u16(b, 15)); nfats = Int(b[17])
    root_entries = Int(u16(b, 18)); tot16 = Int(u16(b, 20)); fsz16 = Int(u16(b, 23))
    tot32 = Int(u32(b, 33)); fsz32 = Int(u32(b, 37)); rootclus = Int(u32(b, 45))
    (bps in (512, 1024, 2048, 4096)) || return "bytes per sector $bps not 512..4096"
    (ispow2int(spc) && spc <= 128) || return "sectors per cluster $spc not a power of two <= 128"
    reserved >= 1 || return "reserved sectors is 0"
    (1 <= nfats <= 4) || return "number of FATs $nfats not 1..4"
    total = tot16 != 0 ? tot16 : tot32
    fatsz = fsz16 != 0 ? fsz16 : fsz32
    (total > 0 && fatsz > 0) || return "total sectors or FAT size is 0"
    root_sectors = cld(root_entries * 32, bps)
    first_data = reserved + nfats * fatsz + root_sectors
    first_data < total || return "data area starts past the end of the volume"
    clusters = (total - first_data) ÷ spc
    kind = clusters < 4085 ? 12 : clusters < 65525 ? 16 : 32
    kind == 32 && root_entries != 0 && return "FAT32 by cluster count but root entries $root_entries != 0"
    kind != 32 && root_entries == 0 && return "FAT12/16 by cluster count but no root directory entries"
    volid = kind == 32 ? u32(b, 68) : u32(b, 40)
    FatGeom(bps, spc, reserved, nfats, root_entries, total, fatsz,
            kind == 32 ? rootclus : 0, kind,
            reserved * bps, (reserved + nfats * fatsz) * bps, root_sectors * bps,
            first_data * bps, spc * bps, clusters,
            string(volid; base = 16, pad = 8),
            b[511] == 0x55 && b[512] == 0xaa)
end

valid_cluster(g::FatGeom, c::Integer) = 2 <= c < g.clusters + 2
cluster_off(g::FatGeom, c::Integer) = g.data_off + (Int(c) - 2) * g.cluster_bytes

"Load the first FAT into memory (bounded by the FAT size the boot sector declares)."
function load_fat(r::RegionHandle, g::FatGeom)
    read_at(r, g.fat_off, min(g.fat_sectors * g.bps, 512 * 1024 * 1024))
end

function fat_entry(fat::Vector{UInt8}, g::FatGeom, c::Integer)
    if g.kind == 12
        i = (Int(c) * 3) ÷ 2
        v = u16(fat, i + 1)
        return isodd(c) ? Int(v >> 4) : Int(v & 0x0fff)
    elseif g.kind == 16
        return Int(u16(fat, Int(c) * 2 + 1))
    else
        return Int(u32(fat, Int(c) * 4 + 1) & 0x0fffffff)
    end
end
is_eoc(g::FatGeom, v) = v >= (g.kind == 12 ? 0xff8 : g.kind == 16 ? 0xfff8 : 0x0ffffff8)

"Follow a cluster chain; stops at end of chain, a free or bad entry, a loop, or `limit` clusters."
function chain(fat, g::FatGeom, c::Integer; limit::Int = 1_000_000)
    out = Int[]; seen = Set{Int}()
    c = Int(c)
    while valid_cluster(g, c) && !(c in seen) && length(out) < limit
        push!(out, c); push!(seen, c)
        v = fat_entry(fat, g, c)
        (v == 0 || is_eoc(g, v) || !valid_cluster(g, v)) && break
        c = v
    end
    out
end

# ---------------- directory entries ----------------

struct DirEntry
    offset::Int                  # absolute image offset of the 8.3 entry
    deleted::Bool
    attr::UInt8
    short_name::String           # "NAME.EXT"; first char "?" when deleted and not recovered
    first_char_status::String    # "live" | "recovered-by-checksum" | "unknown"
    long_name::String            # "" if none
    lfn_status::String           # "none" | "pass" | "fail"
    first_cluster::Int
    size::Int
    is_dir::Bool
    is_dot::Bool                 # "." or ".."
    lfn_offsets::Vector{Int}
    stamps::String               # raw create time/date and write time/date, hex (bytes 13-17, 22-25)
end

function lfn_checksum(name11::AbstractVector{UInt8})
    s = 0x00
    for b in name11
        s = UInt8((((s & 0x01) << 7) + (s >> 1) + b) & 0xff)
    end
    s
end

"8.3 name; `nt` is the entry's byte 12, whose bits 0x08 / 0x10 mean base / extension in lowercase."
function short_name_str(n::AbstractVector{UInt8}, nt::UInt8 = 0x00)
    base = rstrip(String(map(x -> 0x20 <= x < 0x7f ? Char(x) : '?', n[1:8])))
    ext = rstrip(String(map(x -> 0x20 <= x < 0x7f ? Char(x) : '?', n[9:11])))
    (nt & 0x08) != 0 && (base = lowercase(base))
    (nt & 0x10) != 0 && (ext = lowercase(ext))
    isempty(ext) ? base : base * "." * ext
end

function lfn_part(e::AbstractVector{UInt8})
    cu = UInt16[]
    for (a, n) in ((2, 5), (15, 6), (29, 2))
        for k in 0:n-1
            push!(cu, u16(e, a + 2k))
        end
    end
    cu
end

function decode_lfn(parts::Vector{Vector{UInt16}})
    cu = reduce(vcat, parts; init = UInt16[])
    stop = findfirst(==(0x0000), cu)
    stop === nothing || (cu = cu[1:stop-1])
    cu = filter(!=(0xffff), cu)
    try
        return transcode(String, cu)
    catch
        return ""
    end
end

const SFN_CHARS = UInt8[UInt8(c) for c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#\$%&'()-@^_`{}~"]

"""
    parse_dir_buffer(buf, base_offset) -> Vector{DirEntry}

Parses 32-byte entries until an end marker (first byte 0x00). Deleted entries (0xE5) are kept;
for a deleted entry the run of LFN slots right before it is attached only if the LFN checksum
matches some value of the lost first character; that character is recovered only when exactly
one value matches (spec 008 AC5).
"""
parse_dir_buffer(buf::Vector{UInt8}, base_offset::Int) =
    parse_dir_entries(buf, [base_offset + 32i for i in 0:(length(buf) ÷ 32)-1])

"Like parse_dir_buffer, for a folder read from several clusters: `offsets[i]` is slot i's image offset."
function parse_dir_entries(buf::Vector{UInt8}, offsets::Vector{Int})
    out = DirEntry[]
    pending = Tuple{Int,Vector{UInt8}}[]          # (offset, raw 32 bytes) of LFN slots seen
    n = min(length(buf) ÷ 32, length(offsets))
    for i in 0:n-1
        e = buf[32i+1:32i+32]
        first = e[1]
        first == 0x00 && break
        attr = e[12]
        if attr == 0x0f
            push!(pending, (offsets[i+1], e))
            continue
        end
        deleted = first == 0xe5
        name11 = copy(e[1:11])
        first == 0x05 && (name11[1] = 0xe5)
        is_vol = (attr & 0x08) != 0
        if is_vol && (attr & 0x10) == 0
            empty!(pending); continue                # volume label
        end
        clus = Int(u16(e, 27)) | (Int(u16(e, 21)) << 16)
        size = Int(u32(e, 29))
        is_dir = (attr & 0x10) != 0
        is_dot = !deleted && (name11 == UInt8[0x2e; fill(0x20, 10)] || name11 == UInt8[0x2e, 0x2e, fill(0x20, 9)...])
        # long name: the LFN slots immediately before this entry, stored last part first
        long, lfn_status, fcs, lfn_offs = "", "none", deleted ? "unknown" : "live", Int[]
        if !isempty(pending)
            csums = unique([p[2][14] for p in pending])
            parts = [lfn_part(p[2]) for p in reverse(pending)]
            lfn_offs = [p[1] for p in pending]
            if length(csums) == 1
                if !deleted
                    if lfn_checksum(name11) == csums[1]
                        long, lfn_status = decode_lfn(parts), "pass"
                    else
                        lfn_status = "fail"
                    end
                else
                    cands = UInt8[]
                    for c in SFN_CHARS
                        t = copy(name11); t[1] = c
                        lfn_checksum(t) == csums[1] && push!(cands, c)
                    end
                    if !isempty(cands)
                        long, lfn_status = decode_lfn(parts), "pass"
                        if length(cands) == 1
                            name11[1] = cands[1]; fcs = "recovered-by-checksum"
                        end
                    else
                        lfn_status = "fail"
                    end
                end
            else
                lfn_status = "fail"
            end
        end
        sname = short_name_str(name11, e[13])
        if deleted && fcs == "unknown"
            sname = "?" * sname[2:end]
        end
        push!(out, DirEntry(offsets[i+1], deleted, attr, sname, fcs, long, lfn_status,
                            clus, size, is_dir, is_dot, lfn_offs,
                            bytes2hex(vcat(e[14:18], e[23:26]))))
        empty!(pending)
    end
    out
end

display_name(e::DirEntry) = isempty(e.long_name) ? e.short_name : e.long_name

"True when a cluster starts with a valid '.' entry followed by a '..' entry (a directory's first cluster)."
function dot_signature(buf::Vector{UInt8})
    length(buf) < 64 && return nothing
    dot = UInt8[0x2e; fill(0x20, 10)]; dotdot = UInt8[0x2e, 0x2e, fill(0x20, 9)...]
    (buf[1:11] == dot && buf[33:43] == dotdot) || return nothing
    ((buf[12] & 0x10) != 0 && (buf[44] & 0x10) != 0) || return nothing
    self = Int(u16(buf, 27)) | (Int(u16(buf, 21)) << 16)
    parent = Int(u16(buf, 59)) | (Int(u16(buf, 53)) << 16)
    (self, parent)
end

"""
    dir_fragment_score(buf) -> Int

Number of plausible 8.3 entries in a cluster that has no '.'/'..' signature, or 0 when any slot
is implausible. Used to find the later clusters of deleted folders, whose chain is gone.
"""
function dir_fragment_score(buf::Vector{UInt8}, g)
    n = length(buf) ÷ 32
    good = 0
    for i in 0:n-1
        e = @view buf[32i+1:32i+32]
        f = e[1]
        f == 0x00 && return good >= 2 ? good : 0          # end marker: rest unused
        attr = e[12]
        if attr == 0x0f
            (e[13] == 0x00 && e[27] == 0x00 && e[28] == 0x00) || return 0
            continue
        end
        (attr & 0xc0) == 0 || return 0
        for k in 2:11
            c = e[k]
            (c == 0x20 || (0x21 <= c < 0x7f && !(c in (0x22, 0x2a, 0x2b, 0x2c, 0x2f, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x5b, 0x5c, 0x5d, 0x7c)))) || return 0
        end
        (f == 0xe5 || f == 0x05 || (0x21 <= f < 0x7f)) || return 0
        clus = Int(u16(e, 27)) | (Int(u16(e, 21)) << 16)
        (clus == 0 || valid_cluster(g, clus)) || return 0
        good += 1
    end
    good >= 2 ? good : 0
end
