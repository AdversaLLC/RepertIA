# Spec 008 tests: AC1, AC3, AC9, AC10, AC12 (AC2/AC4-AC8 run in tools/score_matrix.jl,
# AC11 in test/fuzz_fat.jl). Needs mkfs.fat, mtools and scryer-prolog.
push!(LOAD_PATH, joinpath(@__DIR__, "..", "src"))
using Test, Hailstorm, SHA
const H = Hailstorm

const MT = Dict("MTOOLS_SKIP_CHECK" => "1", "LC_ALL" => "C.UTF-8")
mt(cmd) = run(setenv(cmd, merge(ENV, MT)))
mtread(cmd) = read(setenv(cmd, merge(ENV, MT)), String)

function small_image(dir)
    img = joinpath(dir, "t.img")
    mt(`mkfs.fat -C -F 16 -S 512 -s 4 -i 0000beef $img 16384`)
    mt(`mmd -i $img ::/A ::/B ::/FLAT`)
    f = joinpath(dir, "x"); write(f, repeat("payload x ", 300))
    mt(`mcopy -i $img $f ::/A/x.txt`)
    g = joinpath(dir, "y"); write(g, repeat("payload y ", 200))
    mt(`mcopy -i $img $g ::/B/y.txt`)
    mt(`mmove -i $img ::/A/x.txt ::/FLAT/x.txt`)
    img
end

struct BadObsPlugin <: Plugin end
H.plugin_id(::BadObsPlugin) = "bad_obs"; H.plugin_version(::BadObsPlugin) = "t"
H.accepts(::BadObsPlugin) = [:image]
H.run_plugin(::BadObsPlugin, ctx::PluginContext) = PluginResult([
    Observation("x", "bad_obs", "t", "s", ctx.image_sha256, 0, 1, "pass", "", "", "none",
                Dict{String,Any}("k" => 1), String[])])

struct ThrowPlugin <: Plugin end
H.plugin_id(::ThrowPlugin) = "throws"; H.plugin_version(::ThrowPlugin) = "t"
H.accepts(::ThrowPlugin) = [:image]
H.run_plugin(::ThrowPlugin, ctx::PluginContext) = error("deliberate failure")

struct SlowPlugin <: Plugin end
H.plugin_id(::SlowPlugin) = "slow"; H.plugin_version(::SlowPlugin) = "t"
H.accepts(::SlowPlugin) = [:image]; H.budget_seconds(::SlowPlugin) = 0.5
H.run_plugin(::SlowPlugin, ctx::PluginContext) = (sleep(5); PluginResult(Observation[]))

struct WritePlugin <: Plugin end
H.plugin_id(::WritePlugin) = "tries_to_write"; H.plugin_version(::WritePlugin) = "t"
H.accepts(::WritePlugin) = [:image]
H.run_plugin(::WritePlugin, ctx::PluginContext) = (write(ctx.artifact.region.img.io, UInt8[1, 2, 3]); PluginResult(Observation[]))

@testset "spec 008" begin
    dir = mktempdir()
    img = small_image(dir)
    sha0 = bytes2hex(open(sha256, img))

    @testset "AC1 observations validated; handle is read-only" begin
        @test_throws ObservationError make_observation(plugin = "p", plugin_version = "1", structure = "s",
            image_sha256 = sha0, offset = 0, length = 1, integrity = "maybe", identity = "i",
            assertion = Dict("a" => 1))
        @test_throws ObservationError make_observation(plugin = "p", plugin_version = "1", structure = "s",
            image_sha256 = sha0, offset = 0, length = 1, integrity = "pass", identity = "",
            assertion = Dict("a" => 1))
        h = H.open_image(img)
        res = H.run_router(h, Plugin[BadObsPlugin(), WritePlugin(), H.FatBootPlugin()])
        close(h)
        bad = only(filter(r -> r.plugin == "bad_obs", res.coverage))
        @test bad.status == "failed" && occursin("invalid observation", bad.detail)
        w = only(filter(r -> r.plugin == "tries_to_write", res.coverage))
        @test w.status == "failed"                      # the stream is open for reading only
        @test any(r -> r.plugin == "fat_boot" && r.status == "ran-found", res.coverage)
        @test bytes2hex(open(sha256, img)) == sha0
    end

    @testset "AC3 crash and overrun become failed rows; the run continues" begin
        h = H.open_image(img)
        res = H.run_router(h, Plugin[ThrowPlugin(), SlowPlugin(), H.FatBootPlugin(), H.FatTreePlugin()];
                           crash_dir = joinpath(dir, "crashes"))
        close(h)
        t = only(filter(r -> r.plugin == "throws", res.coverage))
        @test t.status == "failed" && startswith(t.detail, "crash ")
        @test length(readdir(joinpath(dir, "crashes"))) == 1
        s = only(filter(r -> r.plugin == "slow", res.coverage))
        @test s.status == "failed" && occursin("budget", s.detail)
        @test any(r -> r.plugin == "fat_tree" && r.status == "ran-found", res.coverage)
    end

    @testset "AC9 planted contradiction" begin
        # copy x.txt's deleted entry (in A) into B's folder cluster: two folders claim one file
        bad = joinpath(dir, "contra.img"); cp(img, bad)
        h = H.open_image(bad)
        res = H.run_router(h, Plugin[H.FatBootPlugin(), H.FatTreePlugin()])
        close(h)
        xlive = only([o for o in res.observations if o.structure == "fat.dirent" && !o.assertion["deleted"] &&
                      lowercase(o.assertion["name"]) == "x.txt"])
        dels = [o for o in res.observations if o.structure == "fat.dirent" && o.assertion["deleted"] &&
                o.assertion["first_cluster"] == xlive.assertion["first_cluster"]]
        @test length(dels) >= 1
        src = first(dels)
        ys = [o for o in res.observations if o.structure == "fat.dirent" && !o.assertion["deleted"] &&
              lowercase(o.assertion["name"]) == "y.txt"]
        b_slot = first(ys).offset + 32                     # the free slot right after y.txt in B
        open(bad, "r+") do io
            seek(io, src.offset); ent = read(io, 32)
            seek(io, b_slot); write(io, ent)
        end
        out = joinpath(dir, "contra.out")
        rep = H.rebuild_command(bad, out)
        @test any(f -> f[1] == "contradiction", rep.findings) || any(e -> e.rule == "r02_contradicted", rep.edges)
        row = only(filter(r -> endswith(r.now_path, "/FLAT/x.txt"), rep.rows))
        @test row.before_tier == "unknown"
    end

    @testset "AC10 tiers only from the rule file; identical output twice" begin
        o1 = joinpath(dir, "r1"); o2 = joinpath(dir, "r2")
        r1 = H.rebuild_command(img, o1); r2 = H.rebuild_command(img, o2)
        for f in ("observations.jsonl", "coverage.csv", "edges.csv", "files.csv", "missing.csv", "findings.csv")
            @test read(joinpath(o1, f)) == read(joinpath(o2, f))
        end
        @test all(e -> !isempty(e.rule) && startswith(e.rule, "r"), r1.edges)
        # Julia source sets no tier names on edges outside apply_rules!
        src = read(joinpath(@__DIR__, "..", "src", "rebuild.jl"), String)
        @test !occursin(r"e\.tier\s*=\s*\"", src)
        row = only(filter(r -> endswith(r.now_path, "/FLAT/x.txt"), r1.rows))
        @test row.before_path == "/A/x.txt" && row.before_tier in ("seen", "corroborated")
        @test r1.image_unchanged
    end

    @testset "AC12 custody ledger chain, and recsort reads it" begin
        c = joinpath(dir, "case"); mkpath(c)
        ledger_add(c, "start", "a"); ledger_add(c, "step", "é ünïcode ✓"); ledger_add(c, "seal", "manifest sha256=00")
        n, head, probs = ledger_check(c)
        @test n == 3 && isempty(probs)
        py = """
import sys; sys.path.insert(0, sys.argv[1]); import recsort
n, head, probs, seal = recsort.ledger_check(sys.argv[2]); print(n, head, len(probs))
"""
        recsort_dir = normpath(joinpath(@__DIR__, "..", "..", "recsort"))
        out = read(`python3 -c $py $recsort_dir $c`, String)
        @test split(strip(out)) == [string(n), head, "0"]
        lines = readlines(joinpath(c, "custody.jsonl"))
        for (label, mutated) in (("edited", [lines[1], replace(lines[2], "step" => "stap"), lines[3]]),
                                 ("removed", [lines[1], lines[3]]),
                                 ("reordered", [lines[2], lines[1], lines[3]]))
            d = joinpath(dir, "case_" * label); mkpath(d)
            write(joinpath(d, "custody.jsonl"), join(mutated, "\n") * "\n")
            _, _, p = ledger_check(d)
            @test !isempty(p)
        end
    end
end
