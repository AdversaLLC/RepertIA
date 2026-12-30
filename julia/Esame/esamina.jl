# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Hailstorm contributors
# Uso: julia --project=julia/Esame julia/Esame/esamina.jl < elenco_percorsi > risultati.tsv
using Esame
function main()
    for p in eachline(stdin)
        r = Esame.riconosci(p)
        t = something(r.certo, r.stima)
        s, d = Esame.struttura(p, t)
        println(join((something(r.certo, ""), something(r.stima, ""), r.entropia, r.stampabili, s, first(d, 200)), '\t'))
    end
end
main()
