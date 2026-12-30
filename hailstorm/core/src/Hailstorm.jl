"""
Hailstorm: forensic recovery, folder-history rebuild and sorting, as one orchestrator.
Licence: AGPL-3.0-or-later. Forked in spirit from AI File Sorter (AGPL-3.0); see THIRD_PARTY.md.
"""
module Hailstorm

using SHA, JSON3, Dates

const HAILSTORM_VERSION = "0.8.0-dev"

include("jsonpy.jl")
include("ledger.jl")
include("observation.jl")
include("readhandle.jl")
include("plugin.jl")
include("router.jl")
include("fat/fat.jl")
include("plugins/fat_plugins.jl")
include("plugins/recoverx_plugin.jl")
include("rebuild.jl")
include("cli.jl")

export Observation, make_observation, ObservationError, Plugin, PluginResult, PluginContext,
       Artifact, run_router, open_image, rebuild_command, ledger_add, ledger_check

end
