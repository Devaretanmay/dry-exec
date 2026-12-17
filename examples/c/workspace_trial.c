#include <stdio.h>
#include <stdlib.h>

#include "dryexec.h"

static const char *kind_label(DryexecFsMutationKind kind) {
    switch (kind) {
    case DRYEXEC_FS_MUTATION_KIND_CREATED:
        return "created";
    case DRYEXEC_FS_MUTATION_KIND_MODIFIED:
        return "modified";
    case DRYEXEC_FS_MUTATION_KIND_DELETED:
        return "deleted";
    case DRYEXEC_FS_MUTATION_KIND_INVALID:
    default:
        return "invalid";
    }
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <workspace_dir> <cmd> [args...]\n", argv[0]);
        return 2;
    }

    DryexecTrialOptions opts;
    if (dryexec_trial_options_init(&opts, sizeof(opts)) != DRYEXEC_STATUS_OK) {
        fprintf(stderr, "Failed to initialize dryexec options\n");
        return 1;
    }
    opts.workspace_dir = argv[1];
    opts.argv = (const char *const *)&argv[2];
    opts.argc = (size_t)(argc - 2);

    DryexecTrial *trial = NULL;
    DryexecError *err = NULL;
    if (dryexec_trial_run(&opts, &trial, &err) != DRYEXEC_STATUS_OK) {
        fprintf(stderr, "Trial failed (%d): %s\n",
                (int)dryexec_error_code(err),
                dryexec_error_message(err));
        dryexec_error_free(err);
        return 1;
    }

    size_t count = dryexec_trial_fs_mutation_count(trial);
    const char *reason = dryexec_trial_decision_reason(trial);
    printf("exit_code=%d mutations=%zu risk=%.2f reason=%s\n",
           dryexec_trial_exit_code(trial),
           count,
           (double)dryexec_trial_decision_risk_score(trial),
           reason != NULL ? reason : "(none)");

    for (size_t i = 0; i < count; i++) {
        printf("  [%s] %s\n",
               kind_label(dryexec_trial_fs_mutation_kind(trial, i)),
               dryexec_trial_fs_mutation_path(trial, i));
    }

    if (dryexec_trial_decision_noul(trial) == DRYEXEC_NOUL_AUTO_COMMIT) {
        if (dryexec_trial_commit(trial, DRYEXEC_COMMIT_AUTHORIZATION_NORMAL, &err) != DRYEXEC_STATUS_OK) {
            fprintf(stderr, "Commit failed (%d): %s\n",
                    (int)dryexec_error_code(err),
                    dryexec_error_message(err));
            dryexec_error_free(err);
            dryexec_trial_free(trial);
            return 1;
        }
        printf("Committed trial changes.\n");
    } else {
        if (dryexec_trial_rollback(trial, &err) != DRYEXEC_STATUS_OK) {
            fprintf(stderr, "Rollback failed (%d): %s\n",
                    (int)dryexec_error_code(err),
                    dryexec_error_message(err));
            dryexec_error_free(err);
            dryexec_trial_free(trial);
            return 1;
        }
        dryexec_error_free(err);
        printf("Discarded non-auto-committable trial.\n");
    }

    dryexec_trial_free(trial);
    return 0;
}
