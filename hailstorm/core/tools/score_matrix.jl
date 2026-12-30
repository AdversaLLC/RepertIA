# Rebuild and score every ground-truth folder under ROOT; prints a table and writes ROOT/matrix.csv.
#   julia -t 2 --project=. tools/score_matrix.jl ROOT
push!(LOAD_PATH, joinpath(@__DIR__, "..", "src"))
using Hailstorm, JSON3
include(joinpath(@__DIR__, "eval_fat.jl"))

root = ARGS[1]
rows = []
for d in sort(filter(x -> isdir(joinpath(root, x)) && isfile(joinpath(root, x, "truth.json")), readdir(root)))
    out = joinpath(root, d * ".out"); rm(out; recursive = true, force = true)
    t0 = time()
    rep = Hailstorm.rebuild_command(joinpath(root, d, "image.img"), out)
    secs = round(time() - t0; digits = 1)
    r = evaluate(joinpath(root, d), out)
    c = r["counts"]
    push!(rows, (d, r["files"], r["live_match"] == r["live_listed"] ? "pass" : "FAIL $(r["live_match"])/$(r["live_listed"])",
                 rep.image_unchanged ? "pass" : "FAIL",
                 c["rb"], something(r["rb_precision"], NaN), r["false_parent_rate"], r["rb_recall"],
                 c["linked"], r["linked_recall"], c["unknown"],
                 something(r["path_exact_of_rb"], NaN), c["entry_seen"], "$(c["longname_ok"])/$(c["longname_needed"])",
                 count(f -> f[1] == "contradiction", rep.findings), secs))
    println(join(string.(rows[end]), "  "))
end
hdr = ["case", "files", "AC4_live", "AC2_unchanged", "rb_rows", "rb_precision", "false_parent_rate",
       "rb_recall", "linked_rows", "linked_recall", "unknown_rows", "path_exact_of_rb", "AC5_entries_seen",
       "AC5_longnames", "contradictions", "seconds"]
open(joinpath(root, "matrix.csv"), "w") do io
    println(io, join(hdr, ","))
    foreach(r -> println(io, join(string.(r), ",")), rows)
end
