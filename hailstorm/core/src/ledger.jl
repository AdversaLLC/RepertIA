# Custody ledger: case/custody.jsonl, one hash-chained entry per line.
# Same format as recsort.py (ledger_add / ledger_check), so `hailstorm verify` reads either.

const ZERO_HASH = "0"^64

utcnow() = Dates.format(Dates.now(Dates.UTC), dateformat"yyyy-mm-ddTHH:MM:SS") * "Z"

function entry_hash(e::AbstractDict)
    body = pyjson(Dict{String,Any}(k => e[k] for k in ("n", "time", "kind", "text")))
    bytes2hex(sha256(string(e["prev"], body)))
end

"""
    ledger_add(case_dir, kind, text) -> Dict

Append one entry. If the existing chain is broken the new entry chains from the last line as
written, so the break stays visible to `ledger_check`.
"""
function ledger_add(case_dir::AbstractString, kind::AbstractString, text::AbstractString)
    mkpath(case_dir)
    path = joinpath(case_dir, "custody.jsonl")
    n, prev = 0, ZERO_HASH
    if isfile(path)
        lines = filter(!isempty, readlines(path))
        if !isempty(lines)
            try
                last = JSON3.read(lines[end])
                n, prev = Int(last["n"]), String(last["hash"])
            catch
                n = length(lines)
            end
        end
    end
    e = Dict{String,Any}("n" => n + 1, "time" => utcnow(), "kind" => String(kind),
                         "text" => String(text), "prev" => prev)
    e["hash"] = entry_hash(e)
    open(path, "a") do io
        # field order as Python writes it (insertion order: n, time, kind, text, prev, hash)
        print(io, '{')
        for (i, k) in enumerate(("n", "time", "kind", "text", "prev", "hash"))
            i > 1 && print(io, ", ")
            pyjson_string(io, k); print(io, ": "); pyjson(io, e[k])
        end
        print(io, "}\n")
    end
    e
end

"""
    ledger_check(case_dir) -> (entries, head, problems)

Walk the chain; `entries` is `nothing` when there is no ledger.
"""
function ledger_check(case_dir::AbstractString)
    path = joinpath(case_dir, "custody.jsonl")
    isfile(path) || return (nothing, "", String[])
    prev, n, problems = ZERO_HASH, 0, String[]
    for (lineno, line) in enumerate(readlines(path))
        ok = false
        e = nothing
        try
            e = JSON3.read(line, Dict{String,Any})
            ok = e["n"] == n + 1 && e["prev"] == prev && e["hash"] == entry_hash(e)
        catch
            ok = false
        end
        if !ok
            push!(problems, "entry $lineno does not follow from the one before it (edited, removed or reordered)")
            break
        end
        n, prev = Int(e["n"]), String(e["hash"])
    end
    (n, prev, problems)
end
