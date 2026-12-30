# Folder-tree rebuild: turns Observations into candidate edges with their supporting records,
# asks the Prolog rules for each edge's tier, then derives paths. No tier is set here.

struct Support
    obs::String
    kind::Symbol
    integrity::String
end

mutable struct Edge
    id::String
    kind::Symbol            # :dir | :file
    era::Symbol             # :now | :before
    volume::String
    child::String           # "c<cluster>" or "z<offset>" for files with no cluster
    parent::Int             # parent folder's first cluster (0 = root)
    names::Vector{String}   # names given by the entries that support the edge
    size::Int
    supports::Vector{Support}
    tier::String
    rule::String
end

const TIER_RANK = Dict("corroborated" => 4, "seen" => 3, "linked" => 2, "unknown" => 1, "" => 0)

volume_of(identity::AbstractString) = first(split(identity, ":clus:"))
childkey(a) = a["first_cluster"] == 0 ? "z$(a["__offset"])" : "c$(a["first_cluster"])"
# A deleted entry is the same file as a live one only when cluster, size and the entry's own
# creation and write stamps all match (a move copies the entry; reuse of a freed cluster does not).
same_entry(d, l) = d["first_cluster"] == l["first_cluster"] && d["size"] == l["size"] &&
                   d["stamps"] == l["stamps"]

function build_edges(obs::Vector{Observation})
    edges = Dict{Tuple{String,Symbol,Symbol,String,Int},Edge}()
    function edge!(vol, kind, era, child, parent, size)
        get!(edges, (vol, kind, era, child, parent)) do
            Edge("", kind, era, vol, child, parent, String[], size, Support[], "", "")
        end
    end
    dirents = [o for o in obs if o.structure == "fat.dirent"]
    lives = Dict{Tuple{String,Int,Int},Observation}()     # (vol, cluster, size) of live files
    for o in dirents
        a = merge(o.assertion, Dict{String,Any}("__offset" => o.offset))
        o.assertion["deleted"] && continue
        vol = volume_of(o.identity)
        kind = a["is_dir"] ? :dir : :file
        e = edge!(vol, kind, :now, childkey(a), a["parent_cluster"], a["size"])
        push!(e.names, a["name"]); push!(e.supports, Support(o.id, :live_entry, o.integrity))
        kind == :file && a["first_cluster"] > 0 && (lives[(vol, a["first_cluster"], a["size"])] = o)
    end
    # Folder fragments (free clusters full of entries, folder not stated). A fragment is tied to
    # folder P when a subfolder entry inside it points at cluster X and X's own '..' names P.
    dotdot = Dict{Tuple{String,Int},Observation}()
    for o in obs
        o.structure == "fat.dir_cluster" && o.integrity == "pass" &&
            (dotdot[(volume_of(o.identity), o.assertion["cluster"])] = o)
    end
    anchor = Dict{Tuple{String,Int},Tuple{Int,Vector{String}}}()
    frag_claims = Dict{Tuple{String,Int},Vector{Tuple{Int,Vector{String}}}}()
    for o in dirents
        a = o.assertion
        (a["parent_cluster"] < 0 && a["is_dir"] && a["first_cluster"] > 0) || continue
        vol = volume_of(o.identity)
        d = get(dotdot, (vol, a["first_cluster"]), nothing)
        d === nothing && continue
        push!(get!(frag_claims, (vol, a["parent_cluster"]), Tuple{Int,Vector{String}}[]),
              (d.assertion["parent_cluster"], [o.id, d.id]))
    end
    for (k, cl) in frag_claims
        ps = unique(first.(cl))
        length(ps) == 1 && (anchor[k] = (ps[1], unique(vcat(last.(cl)...))))
    end
    for o in dirents
        a = merge(o.assertion, Dict{String,Any}("__offset" => o.offset))
        o.assertion["deleted"] || continue
        vol = volume_of(o.identity)
        kind = a["is_dir"] ? :dir : :file
        parent = a["parent_cluster"]; skind = :deleted_entry; extra = Support[]
        if parent < 0
            skind = :fragment_entry
            if haskey(anchor, (vol, parent))
                p, ids = anchor[(vol, parent)]
                parent = p
                extra = [Support(i, :fragment_anchor, "pass") for i in ids]
            end
        end
        l = kind == :file ? get(lives, (vol, a["first_cluster"], a["size"]), nothing) : nothing
        l !== nothing && !same_entry(a, l.assertion) && (l = nothing)
        # without a matching live entry, a deleted file is its own identity (a ghost), never the
        # live file that now occupies its cluster
        ck = (kind == :file && l === nothing && a["first_cluster"] > 0) ? "d$(o.offset)" : childkey(a)
        e = edge!(vol, kind, :before, ck, parent, a["size"])
        append!(e.supports, extra)
        name = a["name"]
        if l !== nothing
            push!(e.supports, Support(l.id, :same_cluster_live, l.integrity))
            # lost first letter: if the rest of the 8.3 name equals the live entry's, take its letter
            ls = l.assertion["short_name"]
            if startswith(name, "?") && isempty(a["long_name"]) && length(ls) == length(name) &&
               lowercase(ls[nextind(ls, 1):end]) == lowercase(name[2:end])
                name = (isempty(l.assertion["long_name"]) ? ls : l.assertion["long_name"])
                name = lowercase(name[1:1]) == lowercase(ls[1:1]) ? name : ls
            end
        end
        push!(e.names, name); push!(e.supports, Support(o.id, skind, o.integrity))
    end
    for o in obs
        o.structure == "fat.dir_cluster" || continue
        a = o.assertion; vol = volume_of(o.identity)
        child = "c$(a["cluster"])"
        target = haskey(edges, (vol, :dir, :now, child, a["parent_cluster"])) ? :now : :before
        e = edge!(vol, :dir, target, child, a["parent_cluster"], 0)
        push!(e.supports, Support(o.id, :dotdot, o.integrity))
    end
    # content links: a deleted entry's old clusters hash equal to a live file elsewhere
    byentry = Dict(o.id => o for o in dirents)
    live_hash = Dict{Tuple{String,String},Vector{Observation}}()
    for o in obs
        (o.structure == "fat.content" && !o.assertion["deleted"]) || continue
        push!(get!(live_hash, (volume_of(o.identity), o.assertion["sha256"]), Observation[]), o)
    end
    for o in obs
        (o.structure == "fat.content" && o.assertion["deleted"]) || continue
        vol = volume_of(o.identity)
        old = byentry[o.assertion["of_entry"]]
        for l in get(live_hash, (vol, o.assertion["sha256"]), Observation[])
            le = byentry[l.assertion["of_entry"]]
            e = edge!(vol, :file, :before, "c$(le.assertion["first_cluster"])",
                      old.assertion["parent_cluster"], old.assertion["size"])
            push!(e.names, old.assertion["name"])
            push!(e.supports, Support(o.id, :content_hash, "pass"))
        end
    end
    out = sort!(collect(values(edges)); by = e -> (e.volume, string(e.kind), string(e.era), e.child, e.parent))
    for (i, e) in enumerate(out)
        e.id = "e$i"
        sort!(e.supports; by = s -> (string(s.kind), s.obs))
        unique!(e.names)
    end
    out
end

prolog_integrity(s) = s == "not checked" ? "not_checked" : s

function write_facts(io::IO, edges::Vector{Edge})
    println(io, "% generated facts; one block per run")
    for e in edges
        println(io, "candidate($(e.id), $(e.kind), '$(e.volume)/$(e.child)', $(e.parent), $(e.era)).")
    end
    for e in edges, s in e.supports
        println(io, "support($(e.id), $(s.obs), $(s.kind), $(prolog_integrity(s.integrity))).")
    end
end

"""
    apply_rules!(edges, rules_path, workdir; prolog="scryer-prolog") -> String (engine version line)

Writes facts, runs the rule file in Scryer Prolog, and sets each edge's tier and rule from its
answer. Throws if any edge comes back without an answer.
"""
function apply_rules!(edges::Vector{Edge}, rules_path::AbstractString, workdir::AbstractString;
                      prolog::AbstractString = something(Sys.which("scryer-prolog"), "scryer-prolog"))
    facts = joinpath(workdir, "facts.pl")
    open(io -> write_facts(io, edges), facts, "w")
    prog = joinpath(workdir, "run.pl")
    open(prog, "w") do io
        println(io, ":- initialization((main, halt)).")
        print(io, read(rules_path, String)); println(io)
        print(io, read(facts, String))
    end
    out = read(pipeline(`$prolog $prog`; stderr = joinpath(workdir, "prolog.stderr")), String)
    answers = Dict{String,Tuple{String,String}}()
    for line in split(out, '\n'; keepempty = false)
        p = split(strip(line))
        length(p) == 3 && (answers[p[1]] = (p[2], p[3]))
    end
    for e in edges
        haskey(answers, e.id) || error("rule engine gave no answer for $(e.id); see prolog.stderr")
        e.tier, e.rule = answers[e.id]
    end
    length(answers)
end

# ---------------- paths, derived from tiered edges ----------------

best_edges(es) = begin
    good = filter(e -> e.tier != "unknown", es)
    isempty(good) && return Edge[]
    top = maximum(TIER_RANK[e.tier] for e in good)
    filter(e -> TIER_RANK[e.tier] == top, good)
end

struct PathAnswer
    path::String
    clusters::Vector{Int}   # folder clusters from the root down
    tier::String            # weakest tier along the chain
    rules::Vector{String}
    unresolved::Bool        # a step had no usable record or two equally strong parents
end

"""
Builds folder paths. `era` chooses which edges to prefer for each folder: :now uses live entries
only; :before prefers a folder's earlier location when one is recorded.
"""
function folder_resolver(edges::Vector{Edge})
    by_child = Dict{Tuple{String,String},Vector{Edge}}()
    for e in edges
        e.kind == :dir && push!(get!(by_child, (e.volume, e.child), Edge[]), e)
    end
    function path(vol::String, d::Int, era::Symbol, depth::Int = 0)::PathAnswer
        d == 0 && return PathAnswer("", Int[], "seen", String[], false)
        depth > 64 && return PathAnswer("<loop>", [d], "unknown", String[], true)
        es = get(by_child, (vol, "c$d"), Edge[])
        now = filter(e -> e.era == :now && e.tier != "unknown", es)
        before = best_edges(filter(e -> e.era == :before, es))
        pick = era == :now ? now : (!isempty(before) ? before : now)
        if isempty(pick)
            return PathAnswer("<folder at cluster $d>", [d], "unknown", String[], true)
        end
        parents = unique(e.parent for e in pick)
        if length(parents) > 1
            return PathAnswer("<folder at cluster $d: $(length(parents)) equally strong parents>", [d], "unknown", String[], true)
        end
        e = first(pick)
        nm = filter(!isempty, unique(vcat([x.names for x in pick]...)))
        name = isempty(nm) ? "<folder at cluster $d>" : first(sort(nm))
        up = path(vol, e.parent, era, depth + 1)
        t = TIER_RANK[e.tier] < TIER_RANK[up.tier] ? e.tier : up.tier
        PathAnswer(up.path * "/" * name, vcat(up.clusters, [d]), t, vcat(up.rules, [e.rule]), up.unresolved || isempty(nm))
    end
    path
end

struct FileRow
    volume::String
    child::String
    size::Int
    now_path::String
    before_path::String
    before_tier::String
    before_basis::String
    before_clusters::Vector{Int}
    rules::Vector{String}
    edge_ids::Vector{String}
end

function resolve_files(edges::Vector{Edge})
    fpath = folder_resolver(edges)
    files = Dict{Tuple{String,String},Vector{Edge}}()
    for e in edges
        e.kind == :file && push!(get!(files, (e.volume, e.child), Edge[]), e)
    end
    rows = FileRow[]; ghosts = FileRow[]; findings = Tuple{String,String,String}[]
    for ((vol, child), es) in sort!(collect(files); by = first)
        now = filter(e -> e.era == :now, es)
        before = filter(e -> e.era == :before, es)
        for e in before
            e.tier == "unknown" && e.rule == "r02_contradicted" &&
                push!(findings, ("contradiction", e.id,
                      "file $(child) is placed in more than one earlier folder by separate records"))
        end
        best = best_edges(before)
        if !isempty(now)
            ne = first(now)
            np = fpath(vol, ne.parent, :now)
            nowp = np.path * "/" * first(ne.names)
            if isempty(best)
                # no usable earlier record: the earlier location is unknown, not "here"
                push!(rows, FileRow(vol, child, ne.size, nowp, "", "unknown",
                      isempty(before) ? "no record of an earlier location" : "earlier records contradicted, failed or folder not stated",
                      Int[], vcat(np.rules, [ne.rule]), vcat([ne.id], [e.id for e in before])))
            elseif length(unique(e.parent for e in best)) > 1
                push!(findings, ("ambiguous", join([e.id for e in best], ","),
                      "$(nowp): $(length(best)) earlier folders at the same tier"))
                push!(rows, FileRow(vol, child, ne.size, nowp, "<ambiguous>", "unknown",
                      "equally strong earlier locations", Int[], String[], [e.id for e in best]))
            else
                b = first(best)
                bp = fpath(vol, b.parent, :before)
                name = first(sort(filter(!isempty, b.names)))
                t = TIER_RANK[b.tier] < TIER_RANK[bp.tier] ? b.tier : bp.tier
                push!(rows, FileRow(vol, child, ne.size, nowp, bp.path * "/" * name, t,
                      join(unique(string.(s.kind for s in b.supports)), "+"),
                      bp.clusters, vcat(bp.rules, [b.rule]), [b.id, ne.id]))
            end
        else
            # nothing live holds this cluster: a file that is gone (ghost row)
            for b in (isempty(best) ? before : best)
                bp = fpath(vol, b.parent, :before)
                name = isempty(b.names) ? "<no name>" : first(sort(b.names))
                t = TIER_RANK[b.tier] < TIER_RANK[bp.tier] ? b.tier : bp.tier
                push!(ghosts, FileRow(vol, child, b.size, "", bp.path * "/" * name, t,
                      "missing now: " * join(unique(string.(s.kind for s in b.supports)), "+"),
                      bp.clusters, vcat(bp.rules, [b.rule]), [b.id]))
            end
        end
    end
    rows, ghosts, findings
end
