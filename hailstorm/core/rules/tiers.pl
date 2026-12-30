% Hailstorm tier rules, ISO Prolog (no system-specific built-ins).
% The ONLY place a tier is decided (spec 008 AC10). Julia writes facts; this file judges them.
% Licence: AGPL-3.0-or-later.
%
% Facts supplied per run:
%   candidate(Edge, Kind, Child, Parent, Era).   Kind: dir | file.  Era: now | before.
%   support(Edge, Obs, SupportKind, Integrity).  Integrity: pass | fail | not_checked.
% SupportKind:
%   live_entry          an in-use directory entry places Child in Parent (system-written)
%   deleted_entry       a deleted directory entry placed Child in Parent (system-written)
%   dotdot              Child's own '..' entry names Parent (system-written, other bytes)
%   same_cluster_live   a live file has the deleted entry's first cluster and size
%   content_hash        old clusters hash equal to a live file's content (no shared cluster)
%   fragment_entry      a deleted entry found in a free cluster that states no folder
%   fragment_anchor     a subfolder entry in that fragment points at a folder whose own '..'
%                       names Parent: the fragment's folder is derived, not stated
%
% Tiers: seen, corroborated, linked, unknown. Each answer carries the id of the rule that fired.

rules_version('2026-12-17.2').

passing(E, K) :- support(E, _, K, pass).

% Two earlier ('before') claims put the same child in different parents: a contradiction.
conflict(E) :-
    candidate(E, Kind, Child, Parent, before),
    candidate(E2, Kind, Child, Parent2, before),
    E2 \== E,
    Parent2 \== Parent,
    claim_strength(E2).

% Only claims backed by a passing system-written record can contradict another claim.
claim_strength(E) :- passing(E, deleted_entry).
claim_strength(E) :- passing(E, dotdot).
claim_strength(E) :- passing(E, live_entry).

tier(E, T, R) :- tier_(E, T, R), !.

tier_(E, seen, r01_live_entry) :-
    candidate(E, _, _, _, now), passing(E, live_entry).
tier_(E, unknown, r02_contradicted) :-
    conflict(E).
tier_(E, corroborated, r03_entry_and_dotdot) :-
    support(E, O1, deleted_entry, pass),
    support(E, O2, dotdot, pass),
    O1 \== O2.
tier_(E, seen, r04_deleted_entry_same_cluster) :-
    passing(E, deleted_entry), passing(E, same_cluster_live).
tier_(E, seen, r05_dotdot) :-
    candidate(E, dir, _, _, before), passing(E, dotdot).
tier_(E, seen, r06_deleted_entry) :-
    passing(E, deleted_entry).
tier_(E, linked, r07_content_hash) :-
    passing(E, content_hash).
tier_(E, linked, r08_fragment_anchored) :-
    passing(E, fragment_entry), passing(E, fragment_anchor).
tier_(E, unknown, r09_folder_not_stated) :-
    passing(E, fragment_entry).
tier_(E, unknown, r99_no_passing_record) :-
    candidate(E, _, _, _, _).

% Prints one line per candidate: Edge Tier Rule. Failure-driven loop (ISO).
main :-
    candidate(E, _, _, _, _),
    tier(E, T, R),
    write(E), write(' '), write(T), write(' '), write(R), nl,
    fail.
main.
