# FAT plugins. Each emits Observations only; none asserts a path, a move or a tier.

const FAT_PLUGIN_VERSION = "0.1.0"

# ---------------- volume detection ----------------

struct FatBootPlugin <: Plugin end
plugin_id(::FatBootPlugin) = "fat_boot"
plugin_version(::FatBootPlugin) = FAT_PLUGIN_VERSION
accepts(::FatBootPlugin) = [:image]
budget_seconds(::FatBootPlugin) = 30.0

const MBR_FAT_TYPES = (0x01, 0x04, 0x06, 0x0b, 0x0c, 0x0e)

function run_plugin(p::FatBootPlugin, ctx::PluginContext)
    r = ctx.artifact.region
    obs, arts = Observation[], Artifact[]
    candidates = Tuple{Int,String}[(0, "superfloppy")]
    s0 = read_at(r, 0, 512)
    if length(s0) == 512 && s0[511] == 0x55 && s0[512] == 0xaa
        for k in 0:3
            e = s0[447+16k:462+16k]
            t = e[5]; lba = Int(u32(e, 9)); n = Int(u32(e, 13))
            if t in MBR_FAT_TYPES && lba > 0 && n > 0
                push!(candidates, (lba * 512, "mbr partition $(k+1) type 0x$(string(t; base=16, pad=2))"))
            end
        end
    end
    notes = String[]
    for (off, how) in candidates
        b = read_at(r, off, 512)
        g = parse_boot(b)
        if g isa String
            off == 0 || push!(notes, "$how at $off: $g")
            continue
        end
        volreg = subregion(r, off, g.total_sectors * g.bps)
        push!(obs, make_observation(plugin = plugin_id(p), plugin_version = plugin_version(p),
            structure = "fat.boot", image_sha256 = ctx.image_sha256,
            offset = image_offset(r, off), length = 512,
            integrity = g.sig_ok ? "pass" : "fail",
            integrity_note = g.sig_ok ? "0x55AA present" : "0x55AA missing",
            identity = "fat:$(g.volume_id)@$(image_offset(r, off))",
            assertion = Dict("fat_type" => g.kind, "bytes_per_sector" => g.bps,
                             "sectors_per_cluster" => g.spc, "clusters" => g.clusters,
                             "volume_id" => g.volume_id, "found_as" => how,
                             "volume_bytes" => g.total_sectors * g.bps,
                             "short_volume" => volreg.len < g.total_sectors * g.bps)))
        push!(arts, Artifact("fat@$(image_offset(r, off))", :fat_volume, volreg,
                             Dict{String,Any}("geom" => g, "volume_offset" => image_offset(r, off))))
    end
    PluginResult(obs, arts, join(notes, "; "))
end

# ---------------- helpers shared by the tree plugins ----------------

geom(ctx::PluginContext) = ctx.artifact.info["geom"]::FatGeom
volkey(g::FatGeom, ctx) = "fat:$(g.volume_id)@$(ctx.artifact.info["volume_offset"])"
norm_parent(g::FatGeom, c::Integer) = (g.kind == 32 && c == g.root_cluster) ? 0 : Int(c)

function entry_obs(p::Plugin, ctx::PluginContext, g::FatGeom, e::DirEntry, parent::Int, source::String)
    plausible = (e.first_cluster == 0 && (e.size == 0 || e.is_dir)) || valid_cluster(g, e.first_cluster)
    make_observation(plugin = plugin_id(p), plugin_version = plugin_version(p),
        structure = "fat.dirent", image_sha256 = ctx.image_sha256,
        offset = e.offset, length = 32,
        integrity = plausible ? "pass" : "fail",
        integrity_note = plausible ? "" : "first cluster $(e.first_cluster) outside the data area",
        identity = "$(volkey(g, ctx)):clus:$(e.first_cluster)",
        assertion = Dict("parent_cluster" => parent, "deleted" => e.deleted, "is_dir" => e.is_dir,
                         "name" => display_name(e), "short_name" => e.short_name,
                         "first_char" => e.first_char_status, "long_name" => e.long_name,
                         "lfn" => e.lfn_status, "first_cluster" => norm_parent(g, e.first_cluster),
                         "size" => e.size, "stamps" => e.stamps, "found_in" => source))
end

"Read a whole directory as one slot stream: fixed root for FAT12/16, else its cluster chain."
function read_dir(r::RegionHandle, fat, g::FatGeom, c::Int)
    if c == 0 && g.kind != 32
        b = read_at(r, g.root_off, g.root_len)
        return b, [image_offset(r, g.root_off) + 32i for i in 0:(length(b) ÷ 32)-1]
    end
    start = c == 0 ? g.root_cluster : c
    buf = UInt8[]; offs = Int[]
    for k in chain(fat, g, start; limit = 65536)
        b = read_at(r, cluster_off(g, k), g.cluster_bytes)
        append!(buf, b)
        append!(offs, [image_offset(r, cluster_off(g, k)) + 32i for i in 0:(length(b) ÷ 32)-1])
    end
    buf, offs
end

# ---------------- live tree, with deleted entries found inside live folders ----------------

struct FatTreePlugin <: Plugin end
plugin_id(::FatTreePlugin) = "fat_tree"
plugin_version(::FatTreePlugin) = FAT_PLUGIN_VERSION
accepts(::FatTreePlugin) = [:fat_volume]
budget_seconds(::FatTreePlugin) = 600.0

function run_plugin(p::FatTreePlugin, ctx::PluginContext)
    g = geom(ctx); r = ctx.artifact.region
    fat = load_fat(r, g)
    obs = Observation[]
    todo = [0]; visited = Set{Int}()
    while !isempty(todo)
        d = popfirst!(todo)
        d in visited && continue
        push!(visited, d)
        length(visited) > 1_000_000 && break
        buf, offs = read_dir(r, fat, g, d)
        for e in parse_dir_entries(buf, offs)
            e.is_dot && continue
            push!(obs, entry_obs(p, ctx, g, e, d, "live folder"))
            if !e.deleted && e.is_dir && valid_cluster(g, e.first_cluster)
                push!(todo, norm_parent(g, e.first_cluster))
            end
        end
    end
    PluginResult(obs, Artifact[], "$(length(visited)) live folders read")
end

# ---------------- folder clusters found by their own "." and ".." entries ----------------

struct FatDirClusterPlugin <: Plugin end
plugin_id(::FatDirClusterPlugin) = "fat_dir_clusters"
plugin_version(::FatDirClusterPlugin) = FAT_PLUGIN_VERSION
accepts(::FatDirClusterPlugin) = [:fat_volume]
budget_seconds(::FatDirClusterPlugin) = 900.0

function run_plugin(p::FatDirClusterPlugin, ctx::PluginContext)
    g = geom(ctx); r = ctx.artifact.region
    fat = load_fat(r, g)
    obs = Observation[]
    per_chunk = max(1, (4 * 1024 * 1024) ÷ g.cluster_bytes)
    c = 2
    while c < g.clusters + 2
        n = min(per_chunk, g.clusters + 2 - c)
        blk = read_at(r, cluster_off(g, c), n * g.cluster_bytes)
        isempty(blk) && break
        for k in 0:n-1
            lo = k * g.cluster_bytes
            lo + 64 > length(blk) && break
            cl = c + k
            sig = dot_signature(blk[lo+1:lo+64])
            if sig === nothing
                fat_entry(fat, g, cl) == 0 || continue          # in use: belongs to a live file or folder
                buf = blk[lo+1:min(lo + g.cluster_bytes, length(blk))]
                score = dir_fragment_score(buf, g)
                score == 0 && continue
                push!(obs, make_observation(plugin = plugin_id(p), plugin_version = plugin_version(p),
                    structure = "fat.dir_fragment", image_sha256 = ctx.image_sha256,
                    offset = image_offset(r, cluster_off(g, cl)), length = length(buf),
                    integrity = "not checked",
                    integrity_note = "free cluster whose slots all parse as directory entries; folder not stated",
                    identity = "$(volkey(g, ctx)):clus:$cl",
                    assertion = Dict("cluster" => cl, "entries" => score)))
                for e in parse_dir_buffer(buf, image_offset(r, cluster_off(g, cl)))
                    e.is_dot && continue
                    push!(obs, entry_obs(p, ctx, g, e, -cl, "free folder fragment, folder unknown"))
                end
                continue
            end
            self, parent = sig
            allocated = fat_entry(fat, g, cl) != 0
            push!(obs, make_observation(plugin = plugin_id(p), plugin_version = plugin_version(p),
                structure = "fat.dir_cluster", image_sha256 = ctx.image_sha256,
                offset = image_offset(r, cluster_off(g, cl)), length = 64,
                integrity = self == cl ? "pass" : "fail",
                integrity_note = self == cl ? "'.' points at its own cluster" : "'.' says $self, cluster is $cl",
                identity = "$(volkey(g, ctx)):clus:$cl",
                assertion = Dict("cluster" => cl, "parent_cluster" => norm_parent(g, parent),
                                 "allocated" => allocated,
                                 "contiguity" => allocated ? "chain" : "first cluster only")))
            # entries of folders that no longer exist: the live-tree plugin cannot reach them
            if !allocated && self == cl
                buf = blk[lo+1:min(lo + g.cluster_bytes, length(blk))]
                for e in parse_dir_buffer(buf, image_offset(r, cluster_off(g, cl)))
                    e.is_dot && continue
                    push!(obs, entry_obs(p, ctx, g, e, cl, "freed folder cluster"))
                end
            end
        end
        c += n
    end
    PluginResult(obs, Artifact[], "")
end

# ---------------- content hashes, for links without a shared first cluster ----------------

struct FatContentPlugin <: Plugin end
plugin_id(::FatContentPlugin) = "fat_content"
plugin_version(::FatContentPlugin) = FAT_PLUGIN_VERSION
accepts(::FatContentPlugin) = [:fat_volume]
needs(::FatContentPlugin) = ["fat_tree", "fat_dir_clusters"]
budget_seconds(::FatContentPlugin) = 900.0

function run_plugin(p::FatContentPlugin, ctx::PluginContext)
    g = geom(ctx); r = ctx.artifact.region
    fat = load_fat(r, g)
    entries = vcat(ctx.prior["fat_tree"].observations, ctx.prior["fat_dir_clusters"].observations)
    entries = filter(o -> o.structure == "fat.dirent" && !o.assertion["is_dir"] &&
                          o.assertion["size"] > 0 && o.integrity == "pass", entries)
    live_first = Set((o.assertion["first_cluster"], o.assertion["size"], o.assertion["stamps"])
                     for o in entries if !o.assertion["deleted"])
    obs = Observation[]
    for o in entries
        a = o.assertion; c = a["first_cluster"]; s = a["size"]
        valid_cluster(g, c) || continue
        if !a["deleted"]
            # live file: read along its chain
            h = SHA.SHA256_CTX(); left = s; ok = true
            for k in chain(fat, g, c)
                left <= 0 && break
                b = read_at(r, cluster_off(g, k), min(left, g.cluster_bytes))
                isempty(b) && (ok = false; break)
                SHA.update!(h, b); left -= length(b)
            end
            how = "chain"
        else
            (c, s, a["stamps"]) in live_first && continue   # the same entry, moved: no hash needed
            # deleted file: its chain is gone; read contiguously from the first cluster (inferred)
            b = read_at(r, cluster_off(g, c), s)
            ok = length(b) == s
            h = SHA.SHA256_CTX(); SHA.update!(h, b)
            how = "contiguous from first cluster (inferred)"
        end
        ok || continue
        push!(obs, make_observation(plugin = plugin_id(p), plugin_version = plugin_version(p),
            structure = "fat.content", image_sha256 = ctx.image_sha256,
            offset = image_offset(r, cluster_off(g, c)), length = s,
            integrity = a["deleted"] ? "not checked" : "pass",
            integrity_note = how,
            identity = o.identity,
            assertion = Dict("of_entry" => o.id, "sha256" => bytes2hex(SHA.digest!(h)),
                             "deleted" => a["deleted"], "read" => how)))
    end
    PluginResult(obs, Artifact[], "")
end
