# `hailstorm rebuild IMAGE OUT`: run every plugin, write observations, coverage, tiered edges,
# now/before file table, missing files, findings, a summary and the custody ledger.
# The image is never written; its SHA-256, size and mtime are compared before and after.

csvq(x) = (s = string(x); occursin(r"[\",\n\r]", s) ? "\"" * replace(s, "\"" => "\"\"") * "\"" : s)
function write_csv(path, header, rows)
    open(path, "w") do io
        println(io, join(header, ","))
        for r in rows
            println(io, join(csvq.(r), ","))
        end
    end
end

file_sha(p) = open(io -> bytes2hex(sha256(io)), p, "r")

default_rules() = normpath(joinpath(@__DIR__, "..", "rules", "tiers.pl"))
default_recoverx() = normpath(joinpath(@__DIR__, "..", "..", "recoverx", "bin", "recoverx-linux-x86_64"))

function default_plugins(; recoverx::Union{Nothing,String} = default_recoverx())
    ps = Plugin[FatBootPlugin(), FatTreePlugin(), FatDirClusterPlugin(), FatContentPlugin()]
    recoverx !== nothing && isfile(recoverx) && push!(ps, RecoverxInfoPlugin(recoverx))
    ps
end

struct RebuildReport
    out::String
    image_sha256::String
    image_unchanged::Bool
    edges::Vector{Edge}
    rows::Vector{FileRow}
    ghosts::Vector{FileRow}
    findings::Vector{Tuple{String,String,String}}
    coverage::Vector{CoverageRow}
end

function rebuild_command(image::AbstractString, out::AbstractString;
                         plugins::Vector{<:Plugin} = default_plugins(),
                         rules::AbstractString = default_rules(),
                         prolog::AbstractString = something(Sys.which("scryer-prolog"), "scryer-prolog"))
    image = abspath(image); out = abspath(out)
    isfile(image) || error("not a file: $image")
    if isdir(out) && !isempty(readdir(out))
        error("refusing: $out is not empty")
    end
    startswith(out, dirname(image) * "/") && dirname(image) != "/" &&
        @warn "output folder is next to the image; keep cases on a different drive for real evidence"
    mkpath(out)
    case = joinpath(out, "case"); work = joinpath(out, "work")
    mkpath(case); mkpath(work)
    st0 = stat(image); sha0 = file_sha(image)
    ledger_add(case, "start", "hailstorm $(HAILSTORM_VERSION) rebuild source=$image sha256=$sha0 size=$(st0.size)")

    img = open_image(image)
    res = try
        run_router(img, plugins; crash_dir = joinpath(case, "crashes"), path = image)
    finally
        close(img)
    end
    ledger_add(case, "step", "plugins ran: " * join(unique(r.plugin * "=" * r.status for r in res.coverage), " "))

    obs = sort(res.observations; by = o -> (o.offset, o.structure, o.id))
    open(joinpath(out, "observations.jsonl"), "w") do io
        for o in obs
            println(io, pyjson(obs_dict(o)))
        end
    end
    write_csv(joinpath(out, "coverage.csv"),
              ["artifact", "kind", "plugin", "plugin_version", "status", "observations", "detail"],
              [(r.artifact, r.artifact_kind, r.plugin, r.plugin_version, r.status, r.count, r.detail) for r in res.coverage])
    write_csv(joinpath(case, "timing.csv"), ["artifact", "plugin", "seconds"],
              [(r.artifact, r.plugin, r.seconds) for r in res.coverage])

    edges = build_edges(obs)
    rules_sha = file_sha(rules)
    n = isempty(edges) ? 0 : apply_rules!(edges, rules, work; prolog = prolog)
    ledger_add(case, "step", "tier rules $(basename(rules)) sha256=$rules_sha engine=$(basename(prolog)) answers=$n edges=$(length(edges))")
    write_csv(joinpath(out, "edges.csv"),
              ["edge", "kind", "era", "volume", "child", "parent_cluster", "names", "tier", "rule", "supports"],
              [(e.id, e.kind, e.era, e.volume, e.child, e.parent, join(e.names, " | "), e.tier, e.rule,
                join(["$(s.kind):$(s.obs):$(s.integrity)" for s in e.supports], " ")) for e in edges])

    rows, ghosts, findings = resolve_files(edges)
    # cross-check: recoverx's own reading of each volume against ours
    boots = [o for o in obs if o.structure == "fat.boot"]
    for o in obs
        o.structure == "recoverx.fs" || continue
        haskey(o.assertion, "cluster_bytes") || continue
        mine = [b for b in boots if b.offset == o.offset]
        if isempty(mine)
            push!(findings, ("cross-check", o.id, "recoverx sees $(o.assertion["fs"]) at $(o.offset); no FAT boot sector parsed there"))
        else
            b = first(mine)
            cb = b.assertion["sectors_per_cluster"] * b.assertion["bytes_per_sector"]
            if "FAT$(b.assertion["fat_type"])" != o.assertion["fs"] || cb != o.assertion["cluster_bytes"]
                push!(findings, ("inconsistent", "$(b.id) $(o.id)",
                      "recoverx: $(o.assertion["fs"]) $(o.assertion["cluster_bytes"]) B; fat_boot: FAT$(b.assertion["fat_type"]) $cb B"))
            else
                push!(findings, ("cross-check pass", "$(b.id) $(o.id)",
                      "recoverx agrees: $(o.assertion["fs"]), cluster $(cb) B, $(o.assertion["deleted_files"]) deleted entries by its count"))
            end
        end
    end
    sort!(findings)
    frow(r) = (r.volume, r.child, r.size, r.now_path, r.before_path, r.before_tier, r.before_basis,
               join(r.before_clusters, "/"), join(r.rules, ">"), join(r.edge_ids, " "))
    hdr = ["volume", "child", "size", "now_path", "before_path", "before_tier", "basis",
           "before_folder_clusters", "rules", "edges"]
    write_csv(joinpath(out, "files.csv"), hdr, [frow(r) for r in rows])
    write_csv(joinpath(out, "missing.csv"), hdr, [frow(r) for r in ghosts])
    write_csv(joinpath(out, "findings.csv"), ["kind", "ref", "text"], findings)

    sha1 = file_sha(image); st1 = stat(image)
    unchanged = sha1 == sha0 && st1.size == st0.size && st1.mtime == st0.mtime
    ledger_add(case, "check", "source after run: sha256=$sha1 size=$(st1.size) unchanged=$(unchanged)")

    # summary
    tiers = Dict{String,Int}()
    for r in rows
        r.before_path != r.now_path && (tiers[r.before_tier] = get(tiers, r.before_tier, 0) + 1)
    end
    moved = count(r -> r.before_path != r.now_path, rows)
    open(joinpath(out, "SUMMARY.md"), "w") do io
        println(io, "# Hailstorm rebuild\n")
        println(io, "- Source: `$image`")
        println(io, "- Source SHA-256 before: `$sha0`; after: `$sha1`; unchanged: **$(unchanged ? "pass" : "FAIL")**")
        println(io, "- Tier rules: `$(basename(rules))` SHA-256 `$rules_sha`, run by `$(basename(prolog))`")
        println(io, "\n## Sources swept\n\n| artifact | plugin | status | observations | detail |\n|---|---|---|---|---|")
        for r in res.coverage
            println(io, "| $(r.artifact) | $(r.plugin) | $(r.status) | $(r.count) | $(replace(r.detail, "|" => "/")) |")
        end
        println(io, "\n## Files\n")
        println(io, "- Files present now: $(length(rows))")
        println(io, "- With a recorded earlier location different from now: $moved " *
                    "(" * join(["$t $(tiers[t])" for t in sort(collect(keys(tiers)))], ", ") * ")")
        println(io, "- Missing now, recorded earlier (ghost rows): $(length(ghosts))")
        println(io, "- Findings (contradictions, ambiguities, cross-checks): $(length(findings))")
        println(io, "\nTiers come from the rule file only. `unknown` means contradicted or no passing record.")
    end
    manifest = join(["$(file_sha(joinpath(out, f)))  $f" for f in
                     ("observations.jsonl", "coverage.csv", "edges.csv", "files.csv", "missing.csv", "findings.csv", "SUMMARY.md")], "\n")
    write(joinpath(out, "MANIFEST.sha256"), manifest * "\n")
    ledger_add(case, "seal", "manifest sha256=$(bytes2hex(sha256(manifest * "\n")))")
    RebuildReport(out, sha0, unchanged, edges, rows, ghosts, findings, res.coverage)
end

function main(args::Vector{String} = ARGS)
    if length(args) >= 3 && args[1] == "rebuild"
        r = rebuild_command(args[2], args[3])
        println(read(joinpath(r.out, "SUMMARY.md"), String))
        return r.image_unchanged ? 0 : 3
    elseif length(args) >= 2 && args[1] == "verify-ledger"
        n, head, problems = ledger_check(joinpath(args[2], "case"))
        n === nothing && (println("no ledger"); return 2)
        println("custody ledger: $n entries, head $head")
        foreach(p -> println("FAIL: ", p), problems)
        return isempty(problems) ? 0 : 1
    end
    println("usage: hailstorm rebuild IMAGE OUT | hailstorm verify-ledger OUT")
    2
end
