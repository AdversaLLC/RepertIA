# Evaluator for spec 008: scores a rebuild OUT folder against a generator's truth.json.
#   julia tools/eval_fat.jl TRUTH_DIR OUT_DIR  -> prints metrics, writes OUT_DIR/eval.json
# Licence: AGPL-3.0-or-later.

using JSON3

function read_csv(path)
    lines = readlines(path)
    hdr = split(lines[1], ",")
    rows = Dict{String,String}[]
    for l in lines[2:end]
        f = String[]; cur = IOBuffer(); q = false; i = 1
        cs = collect(l)
        while i <= length(cs)
            c = cs[i]
            if q
                if c == '"' && i < length(cs) && cs[i+1] == '"'
                    write(cur, '"'); i += 1
                elseif c == '"'
                    q = false
                else
                    write(cur, c)
                end
            elseif c == '"'
                q = true
            elseif c == ','
                push!(f, String(take!(cur)))
            else
                write(cur, c)
            end
            i += 1
        end
        push!(f, String(take!(cur)))
        push!(rows, Dict(String(hdr[k]) => f[k] for k in 1:length(hdr)))
    end
    rows
end

const RB = ("seen", "corroborated")

function evaluate(truth_dir, out_dir)
    t = JSON3.read(read(joinpath(truth_dir, "truth.json"), String))
    dircl = Dict(String(d["path"]) => Int(d["cluster"]) for d in t["dirs"])
    rows = read_csv(joinpath(out_dir, "files.csv"))
    bynow = Dict(r["now_path"] => r for r in rows)
    obs = [JSON3.read(l) for l in eachline(joinpath(out_dir, "observations.jsonl"))]
    deleted = [o for o in obs if o["structure"] == "fat.dirent" && o["assertion"]["deleted"]]

    # AC4: live files as mtools lists them
    live_ok = 0
    for l in t["live"]
        r = get(bynow, String(l["path"]), nothing)
        r !== nothing && r["child"] == "c$(l["first_cluster"])" && (live_ok += 1)
    end

    n = length(t["files"])
    m = Dict{String,Int}("rb" => 0, "rb_parent_ok" => 0, "rb_parent_wrong" => 0, "rb_path_exact" => 0,
                         "rb_path_exact_ci" => 0, "linked" => 0, "linked_parent_ok" => 0,
                         "unknown" => 0, "no_row" => 0, "entry_seen" => 0, "longname_ok" => 0,
                         "longname_needed" => 0, "firstchar_unknown" => 0, "unknown_letter_paths" => 0)
    wrong = String[]
    for f in t["files"]
        bp = String(f["before_path"]); parent = dirname(bp)
        chain = Int[]; acc = ""
        for part in split(parent, '/'; keepempty = false)
            acc *= "/" * part; push!(chain, dircl[acc])
        end
        # AC5: the deleted entry left in the old folder
        pc = chain[end]
        hits = [o for o in deleted if o["assertion"]["parent_cluster"] == pc &&
                                      o["assertion"]["first_cluster"] == f["before_cluster"] &&
                                      o["assertion"]["size"] == f["size"]]
        if !isempty(hits)
            m["entry_seen"] += 1
            a = hits[1]["assertion"]
            needs_lfn = basename(bp) != uppercase(basename(bp)) && !occursin(r"^[a-z0-9_]{1,8}(\.[a-z0-9]{1,3})?$", basename(bp))
            if needs_lfn
                m["longname_needed"] += 1
                a["long_name"] == basename(bp) && (m["longname_ok"] += 1)
            end
            a["first_char"] == "unknown" && (m["firstchar_unknown"] += 1)
        end
        # AC6-AC8: the rebuilt earlier location
        r = get(bynow, String(f["now_path"]), nothing)
        if r === nothing
            m["no_row"] += 1; continue
        end
        got = isempty(r["before_folder_clusters"]) ? Int[] : parse.(Int, split(r["before_folder_clusters"], "/"))
        parent_ok = got == chain
        tier = r["before_tier"]
        if tier in RB
            m["rb"] += 1
            if parent_ok
                m["rb_parent_ok"] += 1
            else
                m["rb_parent_wrong"] += 1
                push!(wrong, "$(f["now_path"]): got $(r["before_path"]) [$(r["before_folder_clusters"])], truth $bp [$(join(chain, "/"))]")
            end
            r["before_path"] == bp && (m["rb_path_exact"] += 1)
            lowercase(r["before_path"]) == lowercase(bp) && (m["rb_path_exact_ci"] += 1)
            occursin('?', r["before_path"]) && (m["unknown_letter_paths"] += 1)
        elseif tier == "linked"
            m["linked"] += 1
            parent_ok && (m["linked_parent_ok"] += 1)
        else
            m["unknown"] += 1
        end
    end
    res = Dict{String,Any}(
        "scenario" => t["scenario"], "fat" => t["fat"], "churn_rounds" => t["churn_rounds"],
        "seed" => t["seed"], "files" => n, "live_listed" => length(t["live"]), "live_match" => live_ok,
        "counts" => m,
        "rb_precision" => m["rb"] == 0 ? nothing : m["rb_parent_ok"] / m["rb"],
        "false_parent_rate" => m["rb_parent_wrong"] / n,
        "rb_recall" => m["rb_parent_ok"] / n,
        "linked_recall" => m["linked_parent_ok"] / n,
        "path_exact_of_rb" => m["rb"] == 0 ? nothing : m["rb_path_exact"] / m["rb"],
        "wrong_examples" => first(wrong, 10))
    open(io -> JSON3.pretty(io, res), joinpath(out_dir, "eval.json"), "w")
    res
end

if abspath(PROGRAM_FILE) == @__FILE__
    r = evaluate(ARGS[1], ARGS[2])
    JSON3.pretty(stdout, r); println()
end
