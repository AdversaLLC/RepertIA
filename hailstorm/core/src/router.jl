# Router: runs every plugin that accepts each artifact, in dependency order, each with a time
# budget; new artifacts go back into the queue (fixpoint). Every (artifact, plugin) pair gets a
# coverage row: ran-found, ran-empty, failed, skipped or not-checked (council: Sources Swept).

struct CoverageRow
    artifact::String
    artifact_kind::Symbol
    plugin::String
    plugin_version::String
    status::String               # ran-found | ran-empty | failed | skipped | not-checked
    count::Int
    seconds::Float64
    detail::String
end

struct RunResult
    observations::Vector{Observation}
    coverage::Vector{CoverageRow}
    artifacts::Vector{Artifact}
    results::Dict{Tuple{String,String},PluginResult}   # (artifact id, plugin id) => result
end

function order_plugins(ps::Vector{<:Plugin})
    ids = Dict(plugin_id(p) => p for p in ps)
    done, out = Set{String}(), Plugin[]
    function visit(p, stack)
        id = plugin_id(p)
        id in done && return
        id in stack && error("plugin dependency cycle at $id")
        for d in needs(p)
            haskey(ids, d) && visit(ids[d], (stack..., id))
        end
        push!(done, id); push!(out, p)
    end
    foreach(p -> visit(p, ()), sort(ps; by = plugin_id))
    out
end

"""
    run_with_budget(f, seconds) -> (:ok, value) | (:error, exception, backtrace) | (:timeout,)

Runs `f` on another thread and waits at most `seconds`. A plugin that overruns is abandoned, not
killed: Julia cannot stop a running task. Parsers for hostile input should therefore move to
subprocess plugins (council, Sam); this budget protects the run, not the machine.
"""
function run_with_budget(f, seconds::Real)
    ch = Channel{Any}(1)
    t = Threads.@spawn try
        put!(ch, (:ok, f()))
    catch e
        put!(ch, (:error, e, catch_backtrace()))
    end
    status = timedwait(() -> isready(ch), Float64(seconds); pollint = 0.01)
    status === :ok ? take!(ch) : (:timeout,)
end

function run_router(img::ImageHandle, plugins::Vector{<:Plugin}; crash_dir::String = "",
                    max_artifacts::Int = 10_000, path::String = "")
    ordered = order_plugins(plugins)
    queue = Artifact[Artifact("image", :image, whole(img), Dict{String,Any}("path" => path))]
    seen_artifacts = Artifact[]
    obs = Observation[]
    cov = CoverageRow[]
    results = Dict{Tuple{String,String},PluginResult}()
    while !isempty(queue) && length(seen_artifacts) < max_artifacts
        art = popfirst!(queue)
        push!(seen_artifacts, art)
        for p in ordered
            art.kind in accepts(p) || continue
            pid, pver = plugin_id(p), plugin_version(p)
            missing_deps = [d for d in needs(p) if !haskey(results, (art.id, d))]
            if !isempty(missing_deps)
                push!(cov, CoverageRow(art.id, art.kind, pid, pver, "skipped", 0, 0.0,
                                       "needs " * join(missing_deps, ",") * ", which did not finish"))
                continue
            end
            ctx = PluginContext(art, img.sha256,
                                Dict(d => results[(art.id, d)] for d in needs(p)))
            t0 = time()
            r = run_with_budget(() -> run_plugin(p, ctx), budget_seconds(p))
            dt = round(time() - t0; digits = 3)
            if r[1] === :ok
                res = r[2]::PluginResult
                good = Observation[]
                bad = String[]
                for o in res.observations
                    try
                        validate(o); push!(good, o)
                    catch e
                        push!(bad, sprint(showerror, e))
                    end
                end
                if !isempty(bad)
                    # AC1: a plugin that emits an invalid observation fails as a whole
                    push!(cov, CoverageRow(art.id, art.kind, pid, pver, "failed", 0, dt,
                                           "invalid observation: " * first(bad)))
                    continue
                end
                results[(art.id, pid)] = res
                append!(obs, good)
                append!(queue, res.artifacts)
                push!(cov, CoverageRow(art.id, art.kind, pid, pver,
                                       isempty(good) ? "ran-empty" : "ran-found", length(good), dt,
                                       res.note))
            elseif r[1] === :error
                msg = sprint(showerror, r[2])
                cid = bytes2hex(sha256(pid * "|" * msg))[1:12]
                if !isempty(crash_dir)
                    mkpath(crash_dir)
                    open(joinpath(crash_dir, "crash-$cid.txt"), "w") do io
                        println(io, "plugin: $pid $pver\nartifact: $(art.id) ($(art.kind))\nerror: $msg\n")
                        Base.show_backtrace(io, r[3])
                    end
                end
                push!(cov, CoverageRow(art.id, art.kind, pid, pver, "failed", 0, dt,
                                       "crash $cid: " * first(msg, 300)))
            else
                push!(cov, CoverageRow(art.id, art.kind, pid, pver, "failed", 0, dt,
                                       "exceeded budget of $(budget_seconds(p)) s"))
            end
        end
    end
    RunResult(obs, cov, seen_artifacts, results)
end
