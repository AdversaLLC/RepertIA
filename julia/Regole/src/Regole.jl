# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Hailstorm contributors
"""
Le decisioni sull'esame dei file recuperati, scritte come regole Just.jl: la regola dice che cosa è vero, un motore Prolog
risponde e `perche` lo spiega. Prima regola: un file recuperato è un probabile falso positivo del carving?
Il riferimento è false_positive_carve in src/custodian/validate.py; tools/confronto_regole.py confronta i due.
"""
module Regole

using Just

# Tipo, Byte, Struttura, Prefisso di PhotoRec, Provato dai byte (si/no), Estensione che promette testo (si/no), Stampabili.
# Un file la cui struttura si legge fino in fondo non è mai un falso positivo: per questo ogni motivo passa da non_provato.
const REGOLE = @just([
    ole(doc) <<= true, ole(xls) <<= true, ole(ppt) <<= true, ole(msg) <<= true,
    non_provato(header_size) <<= true, non_provato(truncated) <<= true, non_provato(damaged) <<= true, non_provato(not_checkable) <<= true,
    senza_prova(truncated) <<= true, senza_prova(damaged) <<= true, senza_prova(not_checkable) <<= true,
    grande(f) <<= true, grande(b) <<= true, grande(nessuno) <<= true,

    motivo(ole_troppo_piccolo, T, B, S, P, C, E, R) <<= ole(T) & (B < 1536) & non_provato(S),
    motivo(jpeg_troppo_piccolo, jpeg, B, S, P, C, E, R) <<= (B < 1024) & grande(P) & non_provato(S),
    motivo(danneggiato_e_non_riconosciuto, T, B, damaged, P, no, E, R) <<= true,
    motivo(estensione_di_testo_ma_non_testo, T, B, S, P, no, si, R) <<= (R < 0.7) & non_provato(S),
    motivo(segnato_rotto_da_photorec, T, B, S, b, C, E, R) <<= senza_prova(S)])

const ESTENSIONI_TESTO = ("txt", "md", "csv", "log", "json", "xml", "html", "py")

base(motore) = Logic(REGOLE; engine = motore, memory = nothing)

sino(x) = x ? :si : :no
atomo(s) = Symbol(replace(s, '-' => '_', ' ' => '_'))

function domanda(tipo, byte, struttura, prefisso, certo, est, stampabili)
    t, s, p = atomo(tipo), atomo(struttura), prefisso === nothing ? :nessuno : Symbol(prefisso)
    c, e = sino(certo), sino(est in ESTENSIONI_TESTO)
    @just(motivo(M, $t, $byte, $s, $p, $c, $e, $stampabili))
end

"I motivi per cui il file è un probabile falso positivo; nessun motivo = non lo è."
motivi(kb, dati...) = sort!(unique(r.M for r in ask(kb, domanda(dati...))))
perche(kb, dati...) = string(why(kb, domanda(dati...)))

end
