# Opens the read-only "Now vs Before" view for a rebuild case.
#   julia --project=. tools/view.jl OUT [screenshot.png]
# With a screenshot path it renders offscreen, saves the picture and exits (spec 008 AC14).
# Licence: AGPL-3.0-or-later.
length(ARGS) >= 2 && (ENV["QT_QPA_PLATFORM"] = "offscreen")
using QML
include(joinpath(@__DIR__, "eval_fat.jl"))     # for read_csv

mutable struct RowItem
    now_path::String
    before_path::String
    tier::String
end
mutable struct CovItem
    plugin::String
    status::String
    observations::String
end

out = ARGS[1]
shot = length(ARGS) >= 2 ? abspath(ARGS[2]) : ""
files = read_csv(joinpath(out, "files.csv"))
missing_rows = read_csv(joinpath(out, "missing.csv"))
cov = read_csv(joinpath(out, "coverage.csv"))
rows = RowItem[]
moved = sort(filter(r -> r["before_path"] != "" && r["before_path"] != r["now_path"], files); by = r -> r["before_path"])
rest = sort(filter(r -> !(r["before_path"] != "" && r["before_path"] != r["now_path"]), files); by = r -> r["now_path"])
for r in vcat(moved, rest)
    push!(rows, RowItem(r["now_path"], r["before_path"], r["before_tier"]))
end
for r in missing_rows
    push!(rows, RowItem("", r["before_path"], r["before_tier"]))
end
summary = read(joinpath(out, "SUMMARY.md"), String)
m = match(r"Source: `([^`]*)`", summary)
props = JuliaPropertyMap(
    "source_line" => "Source: " * (m === nothing ? "?" : m.captures[1]) * " · read-only",
    "counts_line" => "$(length(files)) files now · $(length(moved)) with an earlier location · $(length(missing_rows)) missing",
    "screenshot" => shot)
loadqml(joinpath(@__DIR__, "..", "ui", "RebuildView.qml");
        props = props,
        rowsModel = JuliaItemModel(rows),
        coverageModel = JuliaItemModel([CovItem(c["plugin"], c["status"], c["observations"]) for c in cov]))
exec()
isempty(shot) || println(isfile(shot) ? "saved $shot" : "no screenshot written")
