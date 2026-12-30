# Command-line entry for the Julia core. AGPL-3.0-or-later.
push!(LOAD_PATH, joinpath(@__DIR__, "..", "src"))
using Hailstorm
exit(Hailstorm.main(ARGS))
