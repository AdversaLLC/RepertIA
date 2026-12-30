# Spec 008 AC11: damaged FAT images must never crash or hang the orchestrator.
#   julia -t 2 --project=. test/fuzz_fat.jl MATRIX_ROOT OUTFILE [seed]
# Bases: the move and copydel images of each FAT type from tools/run_matrix.sh.
push!(LOAD_PATH, joinpath(@__DIR__, "..", "src"))
using Hailstorm, Random, JSON3
const H = Hailstorm

root, outfile = ARGS[1], ARGS[2]
seed = length(ARGS) >= 3 ? parse(Int, ARGS[3]) : 20261217
rng = Xoshiro(seed)
bases = [joinpath(root, d) for d in ("fat12_move0_s1", "fat16_move0_s1", "fat32_move0_s1",
                                      "fat12_copydel0_s1", "fat16_copydel0_s1", "fat32_copydel0_s1")]
work = mktempdir()

function mutate!(path, kind, truth)
    b = read(path)
    if kind == :cut
        b = b[1:rand(rng, 1:length(b) - 1)]
    elseif kind == :boot
        for _ in 1:rand(rng, 1:6)
            b[rand(rng, 12:48)] = rand(rng, UInt8)
        end
    elseif kind == :fat
        bps = Int(b[12]) | Int(b[13]) << 8; res = Int(b[15]) | Int(b[16]) << 8
        lo = res * bps + 1; hi = min(length(b), lo + 64 * 1024)
        if rand(rng) < 0.3
            b[lo:hi] .= 0x00
        else
            for _ in 1:rand(rng, 10:500)
                b[rand(rng, lo:hi)] = rand(rng, UInt8)
            end
        end
    elseif kind == :dirs
        bps = Int(b[12]) | Int(b[13]) << 8; spc = Int(b[14])
        # damage the first clusters (folders are created first) and the root area
        span = min(length(b), 2 * 1024 * 1024)
        for _ in 1:rand(rng, 50:2000)
            b[rand(rng, 1:span)] = rand(rng, UInt8)
        end
    elseif kind == :blocks
        for _ in 1:rand(rng, 1:20)
            s = rand(rng, 1:length(b) - 4096)
            b[s:s+4095] .= rand(rng, UInt8, 4096)
        end
    end
    write(path, b)
end

results = Dict{String,Any}[]
crashes = 0; hangs = 0; runs = 0
for base in bases, kind in (:cut, :boot, :fat, :dirs, :blocks), v in 1:7
    global crashes, hangs, runs
    img = joinpath(work, "f.img"); cp(joinpath(base, "image.img"), img; force = true)
    mutate!(img, kind, nothing)
    out = joinpath(work, "o"); rm(out; recursive = true, force = true)
    r = H.run_with_budget(() -> H.rebuild_command(img, out), 300)
    runs += 1
    status = r[1] === :ok ? "ok" : r[1] === :error ? "crash" : "hang"
    status == "crash" && (crashes += 1)
    status == "hang" && (hangs += 1)
    failed = r[1] === :ok ? count(c -> c.status == "failed", r[2].coverage) : -1
    push!(results, Dict("base" => basename(base), "kind" => string(kind), "variant" => v,
                        "status" => status, "failed_plugin_rows" => failed,
                        "detail" => r[1] === :error ? first(sprint(showerror, r[2]), 300) : ""))
    status == "ok" || println(basename(base), " ", kind, " ", v, " ", status, " ", results[end]["detail"])
end
summary = Dict("seed" => seed, "runs" => runs, "crashes" => crashes, "hangs" => hangs,
               "runs_with_failed_plugin_rows" => count(r -> r["failed_plugin_rows"] > 0, results),
               "results" => results)
open(io -> JSON3.pretty(io, summary), outfile, "w")
println("runs=$runs crashes=$crashes hangs=$hangs runs_with_failed_plugin_rows=$(summary["runs_with_failed_plugin_rows"])")
