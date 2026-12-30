# Plugin contract (council, Rosa + Theo). A plugin declares what it accepts and needs, gets a
# read-only region and a budget, and returns Observations and new artifacts. It never writes.

abstract type Plugin end

"An input the router can hand to plugins: the image, a detected volume, a carved store..."
struct Artifact
    id::String
    kind::Symbol                 # :image, :fat_volume, ...
    region::RegionHandle
    info::Dict{String,Any}       # e.g. parsed geometry, the plugin that found it
end

struct PluginResult
    observations::Vector{Observation}
    artifacts::Vector{Artifact}
    note::String
end
PluginResult(obs) = PluginResult(obs, Artifact[], "")

"What a plugin can see while it runs: its region, the image hash, earlier results on this artifact."
struct PluginContext
    artifact::Artifact
    image_sha256::String
    prior::Dict{String,PluginResult}     # results of the plugins it `needs`, by id
end

# Interface every plugin implements
plugin_id(p::Plugin) = error("plugin_id not implemented for $(typeof(p))")
plugin_version(p::Plugin) = error("plugin_version not implemented for $(typeof(p))")
accepts(p::Plugin)::Vector{Symbol} = error("accepts not implemented for $(typeof(p))")
needs(p::Plugin)::Vector{String} = String[]
budget_seconds(p::Plugin) = 60.0
licence_boundary(p::Plugin) = :inproc      # :inproc | :lgpl_dylib | :subprocess
run_plugin(p::Plugin, ctx::PluginContext)::PluginResult = error("run_plugin not implemented for $(typeof(p))")
