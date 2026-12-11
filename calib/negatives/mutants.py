# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Each mutant takes one capability away from a copy of the package (variant.py). Patches are
exact text replacements that must apply exactly once, so a mutant never silently becomes a
no-op when the code moves."""
from __future__ import annotations

import os

RUNNER = "pg_claim_gate/runner_inner.py"
VERIFY = "pg_claim_gate/verify.py"
ORACLES = "pg_claim_gate/oracles.py"
SPECPARSE = "pg_claim_gate/specparse.py"
BISECT = "pg_claim_gate/bisect.py"
PATCHES = "pg_claim_gate/patches.py"
SUITES = "pg_claim_gate/suites.py"
BUILDBOX = "pg_claim_gate/buildbox.py"
K1PATCH = "calib/k1patch_build.py"
K3E2 = "calib/k3e2_build.py"
K2B = "calib/k2_build.py"
BUILDS = "pg_claim_gate/builds.py"
E2RUN = "calib/e2_run.py"
# The runner as it was before the nested Landlock domain (kept by the lead outside the repo).
BEFORE_LOCKDOWN = os.environ.get("PCG_NEG_RUNNER_BEFORE_LOCKDOWN",
                                 "/dev/shm/runner_inner.before-lockdown.py")

MUTANTS = {
    # exec lockdown: the current runner with exec_lockdown made a no-op. (Swapping in the
    # whole pre-lockdown runner file stopped working once the runner's interface grew: that
    # file lacks LOG_DIR and the P2 fields, so even the positive control failed and the
    # mutant measured nothing.) Only the capability is taken away.
    "runner_before_lockdown": {
        "capability": "exec lockdown",
        "what": "runner_inner.exec_lockdown returns at once (no nested Landlock domain)",
        "swaps": {RUNNER: (
            "def exec_lockdown(allowed: list[str], writable: list[str] = ()) -> None:\n",
            "def exec_lockdown(allowed: list[str], writable: list[str] = ()) -> None:\n"
            "    return  # capability mutant: no exec lockdown\n")},
    },
    # unprivileged default: steps always run as the bootstrap superuser.
    "runner_steps_as_superuser": {
        "capability": "unprivileged default",
        "what": "Runner.step_user is always 'postgres'",
        "swaps": {RUNNER: (
            'self.step_user = "postgres" if self.superuser else REPORT_ROLE',
            'self.step_user = "postgres"  # MUTANT: steps always as superuser')},
    },
    # contract 3.2, fixed_by: CONFIRMED = REPRODUCED at F^ and NOT_REPRODUCED at F.
    "verify_fixed_by_inverted": {
        "capability": "verify rule 3.2 fixed_by",
        "what": "fixed_by checked like blame (bug expected at F, clean at F^)",
        "swaps": {VERIFY: (
            'bug_at="fixed_by^", clean_at="fixed_by",',
            'bug_at="fixed_by", clean_at="fixed_by^",  # MUTANT')},
    },
    # contract 3.2, blame/fixed_by WRONG: "also reproduces at X^" (the clean end).
    "verify_wrong_ignores_clean_end": {
        "capability": "verify rule 3.2 blame WRONG",
        "what": "reproducing at the clean end no longer makes blame/fixed_by WRONG",
        "swaps": {VERIFY: (
            '    if vb == "REPRODUCED":\n'
            '        wrong.append(f"it also reproduces at {clean_at}")\n',
            '    # MUTANT: the clean-end observation is ignored\n')},
    },
    # contract 3.2, branches: reproduced_but_not_claimed (an under-declared backpatch range).
    "verify_branches_drop_unclaimed": {
        "capability": "verify rule 3.2 branches",
        "what": "reproduced_but_not_claimed is always empty",
        "swaps": {VERIFY: (
            '"reproduced_but_not_claimed": [b for b in rep if b not in aff],',
            '"reproduced_but_not_claimed": [],  # MUTANT')},
    },
    # K1 oracle: regress compare reads judged blocks only.
    "oracle_ignores_judged": {
        "capability": "K1 oracle (judged flag)",
        "what": "regress compare compares every block, judged: false ones included",
        "swaps": {ORACLES: (
            'blocks = [b for b in _orc(claim).get("blocks") or [] '
            'if b.get("judged", True) is not False]',
            'blocks = list(_orc(claim).get("blocks") or [])  # MUTANT: judged ignored')},
    },
    # K1 oracle: line-end whitespace is stripped before comparing (contract 2).
    "oracle_no_rstrip": {
        "capability": "K1 oracle (rstrip)",
        "what": "normalize() no longer strips line ends",
        "swaps": {ORACLES: (
            'lines = [ln.rstrip() for ln in (text or "").replace("\\r\\n", "\\n").split("\\n")]',
            'lines = [ln for ln in (text or "").replace("\\r\\n", "\\n").split("\\n")]'
            '  # MUTANT')},
    },
}

# ------------------------------------------------------------------ E2 (WP12)
# One capability each of WP6 (isolation parser), WP7 (bisect engine), WP9 (patches) and of
# WP12's own set builders. E2_TARGETS names the test classes each mutant must fail
# (tests/test_capability_negatives.py E2MutantPairs runs them on variants under a tmp
# PCG_HOME; "current" runs the same classes on an unmutated variant, which must pass).
E2_MUTANTS = {
    # design 5.3: only nonce-carrying structure lines count; a server NOTICE can print any
    # text, so an un-nonced "step s1a: <... completed>" or header must stay data
    "isospec_trust_unnonced_lines": {
        "capability": "isolation output trust (nonce)",
        "what": "split_blocks also accepts step names without the nonce",
        "swaps": {SPECPARSE: (
            "known = {_nonced(st.name, nonce): st for st in spec.steps()}",
            "known = {**{st.name: st for st in spec.steps()},  # MUTANT: un-nonced trusted\n"
            "             **{_nonced(st.name, nonce): st for st in spec.steps()}}")},
    },
    "isospec_no_perm_cap": {
        "capability": "isolation permutation cap",
        "what": "check() no longer refuses more than LIMITS['permutations'] permutations",
        "swaps": {SPECPARSE: (
            '    if npc > LIMITS["permutations"]:',
            '    if False and npc > LIMITS["permutations"]:  # MUTANT: no permutation cap')},
    },
    "isospec_first_alternative_only": {
        "capability": "isolation expected alternatives",
        "what": "compare() tries <t>.out only, never <t>_N.out",
        "swaps": {SPECPARSE: (
            'for f in sorted(expected, key=_alt_key)]',
            'for f in sorted(expected, key=_alt_key)][:1]  # MUTANT: first file only')},
    },
    # design 4.3 (inverse: R old, NR new; FA/SKIP skip)
    "bisect_skip_as_good": {
        "capability": "bisect skip handling",
        "what": "an unusable probe (FA, SKIP) counts as the good (new) side",
        "swaps": {BISECT: (
            'return {"R": "old", "NR": "new"}.get(obs, "skip")',
            'return {"R": "old", "NR": "new"}.get(obs, "new")  # MUTANT: skip as good')},
    },
    "bisect_infra_as_skip": {
        "capability": "bisect infra retry",
        "what": "INFRA is neither retried nor aborts: it becomes a skip",
        "swaps": {BISECT: (
            '        if obs == "INFRA":',
            '        if obs == "INFRA" and False:  # MUTANT: infra as skip')},
    },
    "bisect_flaky_as_skip": {
        "capability": "bisect FLAKY stop",
        "what": "FLAKY no longer stops the search: it becomes a skip",
        "swaps": {BISECT: (
            '        if obs == "FLAKY":',
            '        if obs == "FLAKY" and False:  # MUTANT: flaky as skip')},
    },
    "bisect_returns_last_R": {
        "capability": "bisect first-new answer",
        "what": "FOUND reports the last old-side commit (off by one) instead of the first new",
        "swaps": {BISECT: (
            "        first = self.hi\n",
            "        first = self.lo  # MUTANT: last R\n")},
    },
    "bisect_random_skip": {
        "capability": "bisect deterministic probe order",
        "what": "after the midpoint, alternatives are tried in random order",
        "swaps": {BISECT: (
            "order = [m] + [c for d in range(1, hi - lo) for c in (m + d, m - d)]",
            "order = [m] + __import__('random').sample(  # MUTANT: random skip order\n"
            "            [c for d in range(1, hi - lo) for c in (m + d, m - d)],\n"
            "            2 * (hi - lo - 1))")},
    },
    "bisect_no_endpoint_check": {
        "capability": "bisect endpoint check",
        "what": "the two bounds are never observed: the search starts at once",
        "swaps": {BISECT: (
            '        self.phase = "lo"\n',
            '        self.phase = "search"  # MUTANT: no endpoint check\n')},
    },
    "bisect_cap_ignores_cached": {
        "capability": "bisect cap",
        "what": "the step cap counts fresh builds only, so cached probes are free",
        "swaps": {BISECT: (
            "if p not in self.seen and len(self.seen) >= self.spec.cap:",
            "if p not in self.seen and self.builds_used >= self.spec.cap:  # MUTANT")},
    },
    # design 6.2: paths from every header kind; 6.7/D4: TAP selected blocks FIXES; 6.3: the
    # build log is never read for infra; 6.6: client, sql/expected and judge from the base
    "patches_plus_b_only": {
        "capability": "patch touched paths",
        "what": "touched paths are only what '+++ b/' lines name (deletes, renames lost)",
        "swaps": {PATCHES: (
            "touched = sorted({p for p in old_paths + new_paths if p})",
            "touched = sorted({p for p in plus_b if p})  # MUTANT: '+++ b/' only")},
    },
    "patches_tap_counts_as_pass": {
        "capability": "D4 tests_not_run",
        "what": "suites that did not run (TAP, harness_unsupported) no longer block FIXES",
        "swaps": {PATCHES: (
            'if not isinstance(t, dict) or t.get("not_run") or t.get("selection") is None:',
            'if not isinstance(t, dict) or t.get("selection") is None:  # MUTANT')},
    },
    "patches_log_marker_infra": {
        "capability": "patched build: no infra from log text",
        "what": "classify_build calls a failed build infra when its log prints a marker",
        "swaps": {BUILDBOX: (
            '    if rc == 0 and st == "ok":\n',
            '    from . import builds as _b  # MUTANT: the log decides infra\n'
            '    if any(mk in (log or b"") for mk in _b._INFRA_MARKERS):\n'
            '        return "infra"\n'
            '    if rc == 0 and st == "ok":\n')},
    },
    "patches_client_from_patched": {
        "capability": "patched suites: client from the base",
        "what": "run_layout takes psql (client_bindir) from the patched install",
        "swaps": {SUITES: (
            '"client_bindir": base_inst.bindir,',
            '"client_bindir": patched_inst.bindir,  # MUTANT')},
    },
    "patches_judge_patched_expected": {
        "capability": "patched suites: judge with base expected files",
        "what": "judge compares with the patched install's expected files",
        "swaps": {SUITES: (
            "    del patched\n    files = expected_files(base.regress_dir, test)",
            "    files = expected_files(patched.regress_dir, test)  # MUTANT")},
    },
    # WP12's own builders: each must make a set test fail
    "k1patch_first_round": {
        "capability": "K1-patch set (last round)",
        "what": "the CONFIRMED rows are read from the first E1 round (30), not the last (44)",
        "swaps": {K1PATCH: (
            'last = max(res["rounds"], key=lambda r: r["round"])',
            'last = min(res["rounds"], key=lambda r: r["round"])  # MUTANT')},
    },
    "k3e2_shift_keeps_window": {
        "capability": "K3-bisect shifted window",
        "what": "a shifted window is F's own block",
        "swaps": {K3E2: (
            "    t2 = t + shift * W\n",
            "    t2 = t  # MUTANT: no shift\n")},
    },
    "k3e2_apply_probe_ignores_reject": {
        "capability": "K3-patch apply probe",
        "what": "a part git apply rejects is ignored",
        "swaps": {K3E2: (
            '        if r.returncode:\n            return {"applied": False, "tree": None, '
            '"failed_part": k,',
            '        if False:  # MUTANT: rejects ignored\n            return {"applied": False, '
            '"tree": None, "failed_part": k,')},
    },
    "k2_no_g1_rewrite": {
        "capability": "K2 repro6 under G1",
        "what": "repro6 statements keep the plain :n_idx/:n_seq the guard refuses",
        "swaps": {K2B: (
            "        new = _PLAIN_VAR.sub(lambda m: f\":'{m.group(1)}'::int\", s)",
            "        new = s  # MUTANT: no G1 rewrite")},
    },
    "k2_unsent_cell_scored": {
        "capability": "K2 cells from the sent text only",
        "what": "a cell measured but not stated in the sent mail is scored",
        "swaps": {K2B: (
            '         "expected": "REPRODUCED", "scored": False,\n'
            '         "why": "measured (evidence.txt r19pre) but not stated in the sent text",',
            '         "expected": "REPRODUCED", "scored": True, "cites": [fails],  # MUTANT\n'
            '         "why": "measured (evidence.txt r19pre) but not stated in the sent text",')},
    },
    # round 2 (r4/e2 lens findings): each reverts one fix; tests/test_lens_r4.py
    "lens_found_contradicted": {
        "capability": "bisect FOUND consistency",
        "what": "_found() ignores recorded observations that contradict the transition",
        "swaps": {BISECT: ("bad = self._contradictions(first)",
                           "bad = []  # MUTANT: no consistency check")},
    },
    "lens_steering_flag_only": {
        "capability": "steering cap on bisect paths",
        "what": "the argv flag alone lifts the steering cap of a default-mode claim",
        "swaps": {BISECT: ("return flag and _exempt_claim(claim)",
                           "return flag  # MUTANT: flag only")},
    },
    "lens_signature_hides_parts": {
        "capability": "patch admission = patch applied",
        "what": "diff headers after a '-- ' line are not refused",
        "swaps": {PATCHES: ("if any(ln.startswith(_HEADER_STARTS) for ln in lines[end + 1:]):",
                            "if False:  # MUTANT: signature hides parts")},
    },
    "lens_empty_selection_fixes": {
        "capability": "D4 strict",
        "what": "an empty suite selection for a non-doc patch allows FIXES",
        "swaps": {PATCHES: ('if not t.get("selection") and not _doc_only(item):',
                            "if False:  # MUTANT: empty selection is fine")},
    },
    "lens_changed_test_unjudged_ignored": {
        "capability": "D4 strict",
        "what": "a test the patch changed that fails against the base expected allows FIXES",
        "swaps": {PATCHES: ('if t.get("unjudged_changed"):',
                            "if False:  # MUTANT: unjudged changed tests ignored")},
    },
    "lens_iso_missing_block_is_mismatch": {
        "capability": "isolation judge states",
        "what": "a judged permutation that never ran is a behaviour mismatch",
        "swaps": {SPECPARSE: ('if any(j not in got for j in idxs):\n        return "not_run"',
                              'if False:\n        return "not_run"')},
    },
    "lens_iso_error_is_mismatch": {
        "capability": "isolation judge states",
        "what": "an unexpected ERROR line is a behaviour mismatch",
        "swaps": {SPECPARSE: ('if err:\n            return "undecided"',
                              'if False:\n            return "undecided"')},
    },
    "lens_load_unbounded": {
        "capability": "patch loading memory",
        "what": "series bodies are read past the running total",
        "swaps": {PATCHES: ("if total > MAX_TOTAL:", "if False:  # MUTANT: no running total")},
    },
    # E1.1 round-5 sync and the WP10 wiring (tests/test_r5_e2.py)
    "r5e2_exempt_ignores_provenance": {
        "capability": "steering cap on bisect paths",
        "what": "regress mode alone exempts a claim whose provenance is partial (pre-F2 rule)",
        "swaps": {BISECT: ('    return verdict.provenance_level(claim) == "full"',
                           "    return True  # MUTANT: provenance ignored")},
    },
    "r5e2_tree_default_only": {
        "capability": "tree pool wiring",
        "what": "a miss always builds in rg-<lane>-<flavor>, whatever the grid and the gate",
        "swaps": {BUILDS: ("tree_name = _tree_for(sha, lane, flavor, tree=tree, grid=grid)",
                           'tree_name = f"rg-{lane}-{flavor}"  # MUTANT: no pool')},
    },
    "r5e2_probe_into_inst": {
        "capability": "probe builds never touch inst/",
        "what": "a probe build lands in inst/<key>, where verdicts read installs",
        "swaps": {BUILDS: ("inst = _p(PROBE_DIR, tree_name, key)",
                           'inst = _p("inst", key)  # MUTANT: probe into inst/')},
    },
    "r5e2_campaign_unsourced_ok": {
        "capability": "calibration runners refuse unsourced claims",
        "what": "a campaign runs claims with partial provenance without the flag",
        "swaps": {E2RUN: ('bool(calib_unsourced_ok), "campaign claims")',
                          'True, "campaign claims")  # MUTANT: never refuses')},
    },
}
_O = "tests.test_capability_negatives"
_L = "tests.test_lens_r4"
_R5 = "tests.test_r5_e2"
E2_TARGETS = {
    "isospec_trust_unnonced_lines": {"module": "tests.test_specparse", "must_fail": [
        "Output.test_forged_completed_line_via_notice",
        "Output.test_forged_starting_permutation_ignored"]},
    "isospec_no_perm_cap": {"module": "tests.test_specparse", "must_fail": [
        "Refusals.test_perm_bomb_refused"]},
    "isospec_first_alternative_only": {"module": "tests.test_specparse", "must_fail": [
        "Output.test_any_alternative_match_records_file"]},
    "bisect_skip_as_good": {"module": "tests.test_bisect", "must_fail": [
        "Engine.test_skip_straddle_ambiguous"]},
    "bisect_infra_as_skip": {"module": "tests.test_bisect", "must_fail": [
        "Engine.test_infra_retried_then_aborted"]},
    "bisect_flaky_as_skip": {"module": "tests.test_bisect", "must_fail": [
        "Engine.test_flaky_stops_not_skipped"]},
    "bisect_returns_last_R": {"module": "tests.test_bisect", "must_fail": [
        "Engine.test_inverse_exact_on_monotone_all_offsets"]},
    "bisect_random_skip": {"module": "tests.test_bisect", "must_fail": [
        "Engine.test_skip_order_deterministic"]},
    "bisect_no_endpoint_check": {"module": "tests.test_bisect", "must_fail": [
        "Engine.test_bounds_invalid_both_R", "Engine.test_bounds_invalid_both_NR"]},
    "bisect_cap_ignores_cached": {"module": "tests.test_bisect", "must_fail": [
        "Engine.test_cap_counts_cached_probes"]},
    "patches_plus_b_only": {"module": "tests.test_patches", "must_fail": [
        "Admit.test_touched_includes_deletes_renames"]},
    "patches_tap_counts_as_pass": {"module": "tests.test_patches", "must_fail": [
        "TestsNotRun.test_tap_selected_gives_tests_not_run"]},
    "patches_log_marker_infra": {"module": "tests.test_buildbox", "must_fail": [
        "Spec.test_infra_marker_text_is_does_not_build"]},
    "patches_client_from_patched": {"module": "tests.test_suites", "must_fail": [
        "Roles.test_client_is_base_install"]},
    "patches_judge_patched_expected": {"module": "tests.test_suites", "must_fail": [
        "Roles.test_judge_uses_base_expected"]},
    "k1patch_first_round": {"module": _O, "must_fail": [
        "BuildersReproduceSets.test_k1patch_rebuild_equals_file"]},
    "k3e2_shift_keeps_window": {"module": _O, "must_fail": [
        "BuildersReproduceSets.test_k3e2_rebuild_equals_file"]},
    "k3e2_apply_probe_ignores_reject": {"module": _O, "must_fail": [
        "K3e2Classes.test_k3_patch_parts_pinned_and_apply_as_designed"]},
    "k2_no_g1_rewrite": {"module": _O, "must_fail": [
        "BuildersReproduceSets.test_k2_rebuild_equals_file"]},
    "k2_unsent_cell_scored": {"module": _O, "must_fail": [
        "BuildersReproduceSets.test_k2_rebuild_equals_file"]},
    "lens_found_contradicted": {"module": _L, "must_fail": [
        "NonMonotoneNeverFound.test_contradicted_transition_is_ambiguous",
        "NonMonotoneNeverFound.test_bisect_request_writes_no_first_commit"]},
    "lens_steering_flag_only": {"module": _L, "must_fail": [
        "SteeringCapNeedsRegressMode.test_bisect_request_caps_default_claim_with_flag",
        "SteeringCapNeedsRegressMode.test_campaign_jobs_cap_default_claim_with_flag"]},
    "lens_signature_hides_parts": {"module": _L, "must_fail": [
        "SignatureIsNoHidingPlace.test_header_after_signature_refused"]},
    "lens_empty_selection_fixes": {"module": _L, "must_fail": [
        "NoFixesWithoutJudgedTests.test_empty_selection_is_not_fixes"]},
    "lens_changed_test_unjudged_ignored": {"module": _L, "must_fail": [
        "NoFixesWithoutJudgedTests.test_changed_test_that_fails_blocks_fixes"]},
    "lens_iso_missing_block_is_mismatch": {"module": _L, "must_fail": [
        "IsolationJudgeStates.test_states"]},
    "lens_iso_error_is_mismatch": {"module": _L, "must_fail": [
        "IsolationJudgeStates.test_states"]},
    "lens_load_unbounded": {"module": _L, "must_fail": [
        "LoadIsBounded.test_series_reads_stop_at_the_total"]},
    "r5e2_exempt_ignores_provenance": {"module": _R5, "must_fail": [
        "SteeringExemptionNeedsFullProvenance.test_partial_regress_claim_is_not_steering_trusted",
        "SteeringExemptionNeedsFullProvenance."
        "test_campaign_bisect_job_on_partial_claim_is_capped"]},
    "r5e2_tree_default_only": {"module": _R5, "must_fail": [
        "TreeChoiceWired.test_gate_open_grid_routes_to_nearest_tree"]},
    "r5e2_probe_into_inst": {"module": _R5, "must_fail": [
        "TreeChoiceWired.test_probe_install_goes_to_inst_probe_without_gc"]},
    "r5e2_campaign_unsourced_ok": {"module": _R5, "must_fail": [
        "CampaignRefusesUnsourcedClaims.test_partial_claim_campaign_refused_without_flag"]},
}
# the classes run on the unmutated variant for each target module (the classes the mutants
# above hit); a whole-module run is the owner's (tests/test_bisect.py GitBisect needs git
# bisect on a tmp repository and is not a mutant target)
E2_CURRENT = {
    "tests.test_specparse": ["Refusals", "Output"],
    "tests.test_bisect": ["Engine"],
    "tests.test_patches": ["Admit", "TestsNotRun"],
    "tests.test_buildbox": ["Spec"],
    "tests.test_suites": ["Roles"],
    _O: ["K1PatchSet", "K3e2Classes", "BuildersReproduceSets"],
    _L: ["NonMonotoneNeverFound", "EndpointObservations", "SteeringCapNeedsRegressMode",
         "SignatureIsNoHidingPlace", "NoFixesWithoutJudgedTests", "IsolationJudgeStates",
         "LoadIsBounded"],
    _R5: ["SteeringExemptionNeedsFullProvenance", "TreeChoiceWired",
          "CampaignRefusesUnsourcedClaims"],
}
E2_MUTANT_NAMES = tuple(E2_MUTANTS)
MUTANTS.update(E2_MUTANTS)
