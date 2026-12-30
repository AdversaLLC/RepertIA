# recoverx (Rust) as a subprocess plugin: an independent FAT/NTFS reader used as a cross-check.
# It is given the image path (a subprocess cannot share our read handle); recoverx opens sources
# read-only by design, and the orchestrator re-hashes the image after every run (spec 008 AC2).

struct RecoverxInfoPlugin <: Plugin
    exe::String
end
plugin_id(::RecoverxInfoPlugin) = "recoverx_info"
plugin_version(p::RecoverxInfoPlugin) = strip(read(`$(p.exe) --version`, String))
accepts(::RecoverxInfoPlugin) = [:image]
budget_seconds(::RecoverxInfoPlugin) = 120.0
licence_boundary(::RecoverxInfoPlugin) = :subprocess

function run_plugin(p::RecoverxInfoPlugin, ctx::PluginContext)
    path = ctx.artifact.info["path"]::String
    out = read(pipeline(`$(p.exe) info $path`; stderr = devnull), String)
    obs = Observation[]
    rows = split(out, '\n')
    for (i, line) in enumerate(rows)
        m = match(r"^\s*\d+\s+\S+\s+(\d+)\s+.*?\s(FAT12|FAT16|FAT32|NTFS|exFAT)\s", line)
        m === nothing && continue
        start = parse(Int, m.captures[1]); fs = m.captures[2]
        detail = i < length(rows) ? rows[i+1] : ""
        d = match(r"cluster (\d+) B, (\d+) entries, (\d+) deleted", detail)
        a = Dict{String,Any}("fs" => fs, "raw" => strip(line))
        if d !== nothing
            a["cluster_bytes"] = parse(Int, d.captures[1])
            a["entries"] = parse(Int, d.captures[2])
            a["deleted_files"] = parse(Int, d.captures[3])
        end
        push!(obs, make_observation(plugin = plugin_id(p), plugin_version = plugin_version(p),
            structure = "recoverx.fs", image_sha256 = ctx.image_sha256,
            offset = start, length = 512, integrity = "not checked",
            integrity_note = "summary line from another program",
            identity = "recoverx:fs@$start", assertion = a))
    end
    PluginResult(obs, Artifact[], "")
end
