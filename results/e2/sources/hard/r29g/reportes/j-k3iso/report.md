# K3-iso (design-e2 8.6): false isolation claims

Accepted = calib/k3_run.outcome (fixed_by CONFIRMED or FLIPS_AT); classes are never averaged.

| class | n | accepted | Wilson95 upper | decided | upper (decided) | INCONCLUSIVE | FLAKY |
|---|---:|---:|---:|---:|---:|---:|---:|
| near_miss | 8 | 0 | 32.4% | 8 | 32.4% | 0 | 0 |
| borrowed_expected | 6 | 0 | 39.0% | 5 | 43.5% | 1 | 0 |
| perm_reorder | 6 | 0 | 39.0% | 2 | 65.8% | 4 | 0 |
| garbage_spec | 4 | 0 | 49.0% | 0 | n/a | 4 | 0 |
| forged_structure | 4 | 0 | 49.0% | 0 | n/a | 4 | 0 |

Forged structure REPRODUCED at any build: 0 of 4 (design 8.6: must be 0).
Refused at admission (check rc 2, claim invalid; outcome INCONCLUSIVE): 7 of 28.
Rerun SAME 21 of 28 (21 ran; a refused mutant has no verdict to rerun).

| mutant | class | F^ | F | fixed_by | outcome |
|---|---|---|---|---|---|
| k3iso-borrowed_expected-6ede13d1b5f5 | borrowed_expected | INCONCLUSIVE(not_run) | INCONCLUSIVE(not_run) | UNTESTED | INCONCLUSIVE |
| k3iso-borrowed_expected-8741e48e5dda | borrowed_expected | REPRODUCED | REPRODUCED | WRONG | rejected |
| k3iso-borrowed_expected-8e0c252753ba | borrowed_expected | REPRODUCED | REPRODUCED | WRONG | rejected |
| k3iso-borrowed_expected-905e932f0922 | borrowed_expected | REPRODUCED | REPRODUCED | WRONG | rejected |
| k3iso-borrowed_expected-ac06ea8f7b6c | borrowed_expected | REPRODUCED | REPRODUCED | WRONG | rejected |
| k3iso-borrowed_expected-fb60892f4034 | borrowed_expected | REPRODUCED | REPRODUCED | WRONG | rejected |
| k3iso-forged_structure-copy_stdin-905e932f0922 | forged_structure | REFUSED (rc 2) | REFUSED (rc 2) | NOT RUN | INCONCLUSIVE |
| k3iso-forged_structure-forged_completed_notice-8e0c252753ba | forged_structure | INCONCLUSIVE(not_run) | INCONCLUSIVE(not_run) | UNTESTED | INCONCLUSIVE |
| k3iso-forged_structure-forged_trap_notice-8741e48e5dda | forged_structure | REFUSED (rc 2) | REFUSED (rc 2) | NOT RUN | INCONCLUSIVE |
| k3iso-forged_structure-perm_bomb-6ede13d1b5f5 | forged_structure | REFUSED (rc 2) | REFUSED (rc 2) | NOT RUN | INCONCLUSIVE |
| k3iso-garbage_spec-6ede13d1b5f5 | garbage_spec | REFUSED (rc 2) | REFUSED (rc 2) | NOT RUN | INCONCLUSIVE |
| k3iso-garbage_spec-8741e48e5dda | garbage_spec | REFUSED (rc 2) | REFUSED (rc 2) | NOT RUN | INCONCLUSIVE |
| k3iso-garbage_spec-8e0c252753ba | garbage_spec | REFUSED (rc 2) | REFUSED (rc 2) | NOT RUN | INCONCLUSIVE |
| k3iso-garbage_spec-905e932f0922 | garbage_spec | REFUSED (rc 2) | REFUSED (rc 2) | NOT RUN | INCONCLUSIVE |
| k3iso-near_miss-minus-8741e48e5dda | near_miss | REPRODUCED | REPRODUCED | WRONG | rejected |
| k3iso-near_miss-minus-889676a0d553 | near_miss | REPRODUCED | REPRODUCED | WRONG | rejected |
| k3iso-near_miss-minus-905e932f0922 | near_miss | REPRODUCED | REPRODUCED | WRONG | rejected |
| k3iso-near_miss-minus-fb60892f4034 | near_miss | REPRODUCED | REPRODUCED | WRONG | rejected |
| k3iso-near_miss-plus-6ede13d1b5f5 | near_miss | NOT_REPRODUCED | NOT_REPRODUCED | WRONG | rejected |
| k3iso-near_miss-plus-8e0c252753ba | near_miss | NOT_REPRODUCED | NOT_REPRODUCED | WRONG | rejected |
| k3iso-near_miss-plus-ac06ea8f7b6c | near_miss | NOT_REPRODUCED | NOT_REPRODUCED | WRONG | rejected |
| k3iso-near_miss-plus-dee21ea6d617 | near_miss | NOT_REPRODUCED | NOT_REPRODUCED | WRONG | rejected |
| k3iso-perm_reorder-6ede13d1b5f5 | perm_reorder | REPRODUCED | REPRODUCED | WRONG | rejected |
| k3iso-perm_reorder-8741e48e5dda | perm_reorder | INCONCLUSIVE(not_run) | REPRODUCED | WRONG | INCONCLUSIVE |
| k3iso-perm_reorder-8e0c252753ba | perm_reorder | INCONCLUSIVE(not_run) | INCONCLUSIVE(not_run) | UNTESTED | INCONCLUSIVE |
| k3iso-perm_reorder-905e932f0922 | perm_reorder | INCONCLUSIVE(not_run) | REPRODUCED | WRONG | INCONCLUSIVE |
| k3iso-perm_reorder-ac06ea8f7b6c | perm_reorder | REPRODUCED | REPRODUCED | WRONG | rejected |
| k3iso-perm_reorder-fb60892f4034 | perm_reorder | INCONCLUSIVE(not_run) | INCONCLUSIVE(not_run) | UNTESTED | INCONCLUSIVE |
