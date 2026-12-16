#define _POSIX_C_SOURCE 200809L

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "dryexec.h"

static void write_file_str(const char *path, const char *content) {
    FILE *f = fopen(path, "wb");
    assert(f != NULL);
    size_t len = strlen(content);
    assert(fwrite(content, 1, len, f) == len);
    assert(fclose(f) == 0);
}

static void write_file_bytes(const char *path, const unsigned char *data, size_t len) {
    FILE *f = fopen(path, "wb");
    assert(f != NULL);
    assert(fwrite(data, 1, len, f) == len);
    assert(fclose(f) == 0);
}

static char *read_file_alloc(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    assert(f != NULL);
    assert(fseek(f, 0, SEEK_END) == 0);
    long sz = ftell(f);
    assert(sz >= 0);
    assert(fseek(f, 0, SEEK_SET) == 0);
    char *buf = (char *)malloc((size_t)sz + 1);
    assert(buf != NULL);
    size_t n = fread(buf, 1, (size_t)sz, f);
    assert(n == (size_t)sz);
    buf[n] = '\0';
    assert(fclose(f) == 0);
    if (out_len) {
        *out_len = n;
    }
    return buf;
}

static int file_exists(const char *path) {
    struct stat st;
    return lstat(path, &st) == 0;
}

static int g_dir_seq = 0;

static void make_tmpdir(char *tmpl, const char *tag) {
    snprintf(tmpl, 256, "/tmp/libdryexec_%s_%ld_%d", tag, (long)getpid(), g_dir_seq++);
    assert(mkdir(tmpl, 0755) == 0);
}

static void test_workspace_commit_and_rollback(void) {
    char ws[256];
    make_tmpdir(ws, "commit");

    char p_state[512], p_keep[512], p_created[512];
    snprintf(p_state, sizeof(p_state), "%s/state.txt", ws);
    snprintf(p_keep, sizeof(p_keep), "%s/keep.txt", ws);
    snprintf(p_created, sizeof(p_created), "%s/created.txt", ws);

    write_file_str(p_state, "before");
    write_file_str(p_keep, "keep");

    const char *argv[] = {
        "/bin/sh",
        "-c",
        "printf after > state.txt; printf created > created.txt; rm keep.txt",
    };
    DryexecTrialOptions opts;
    assert(dryexec_trial_options_init(&opts, sizeof(opts)) == DRYEXEC_STATUS_OK);
    opts.workspace_dir = ws;
    opts.argv = argv;
    opts.argc = 3;

    DryexecTrial *trial = NULL;
    DryexecError *err = NULL;
    assert(dryexec_trial_run(&opts, &trial, &err) == DRYEXEC_STATUS_OK);
    assert(err == NULL);
    assert(trial != NULL);
    assert(dryexec_trial_state(trial) == DRYEXEC_TRIAL_STATE_PENDING_REVIEW);

    /* Original workspace untouched while awaiting decision */
    char *pre = read_file_alloc(p_state, NULL);
    assert(strcmp(pre, "before") == 0);
    free(pre);
    assert(file_exists(p_keep));
    assert(!file_exists(p_created));

    size_t count = dryexec_trial_fs_mutation_count(trial);
    assert(count >= 3);
    int seen_mod = 0, seen_created = 0, seen_deleted = 0;
    for (size_t i = 0; i < count; i++) {
        DryexecFsMutationKind kind = dryexec_trial_fs_mutation_kind(trial, i);
        const char *path = dryexec_trial_fs_mutation_path(trial, i);
        assert(path != NULL);
        if (strcmp(path, "state.txt") == 0 && kind == DRYEXEC_FS_MUTATION_KIND_MODIFIED) {
            seen_mod = 1;
            assert(dryexec_trial_fs_mutation_original_size(trial, i) == 6);
            assert(dryexec_trial_fs_mutation_mutated_size(trial, i) == 5);
            assert(dryexec_trial_fs_mutation_capture_complete(trial, i));
            assert(!dryexec_trial_fs_mutation_is_truncated(trial, i));
            uint8_t sha_orig[32], sha_mut[32];
            assert(dryexec_trial_fs_mutation_original_sha256(trial, i, sha_orig));
            assert(dryexec_trial_fs_mutation_mutated_sha256(trial, i, sha_mut));
            assert(memcmp(sha_orig, sha_mut, 32) != 0);
        } else if (strcmp(path, "created.txt") == 0 && kind == DRYEXEC_FS_MUTATION_KIND_CREATED) {
            seen_created = 1;
        } else if (strcmp(path, "keep.txt") == 0 && kind == DRYEXEC_FS_MUTATION_KIND_DELETED) {
            seen_deleted = 1;
        }
    }
    assert(seen_mod && seen_created && seen_deleted);

    /* Invalid index handling */
    assert(dryexec_trial_fs_mutation_kind(trial, 999) == DRYEXEC_FS_MUTATION_KIND_INVALID);
    assert(dryexec_trial_fs_mutation_path(trial, 999) == NULL);

    assert(dryexec_trial_commit(trial, DRYEXEC_COMMIT_AUTHORIZATION_NORMAL, &err) == DRYEXEC_STATUS_OK);
    assert(dryexec_trial_state(trial) == DRYEXEC_TRIAL_STATE_COMMITTED);

    char *post_state = read_file_alloc(p_state, NULL);
    char *post_created = read_file_alloc(p_created, NULL);
    assert(strcmp(post_state, "after") == 0);
    assert(strcmp(post_created, "created") == 0);
    assert(!file_exists(p_keep));
    free(post_state);
    free(post_created);
    dryexec_trial_free(trial);

    /* Separate rollback trial leaves original intact and blocks post-rollback commit */
    const char *rb_argv[] = {"/bin/sh", "-c", "printf discard > state.txt"};
    opts.argv = rb_argv;
    opts.argc = 3;
    assert(dryexec_trial_run(&opts, &trial, &err) == DRYEXEC_STATUS_OK);
    assert(dryexec_trial_rollback(trial, &err) == DRYEXEC_STATUS_OK);
    assert(dryexec_trial_state(trial) == DRYEXEC_TRIAL_STATE_ROLLED_BACK);
    assert(dryexec_trial_commit(trial, DRYEXEC_COMMIT_AUTHORIZATION_NORMAL, &err) ==
           DRYEXEC_STATUS_INVALID_STATE);
    dryexec_error_free(err);
    err = NULL;

    post_state = read_file_alloc(p_state, NULL);
    assert(strcmp(post_state, "after") == 0);
    free(post_state);
    dryexec_trial_free(trial);
}

static void test_escalation_and_prohibition_gates(void) {
    char ws[256];
    make_tmpdir(ws, "gates");
    char p_file[512];
    snprintf(p_file, sizeof(p_file), "%s/f.txt", ws);
    write_file_str(p_file, "base");

    /* 1. Blocked non-zero exit refuses both NORMAL and APPROVE_ESCALATED */
    const char *fail_argv[] = {"/bin/sh", "-c", "printf bad > f.txt; exit 1"};
    DryexecTrialOptions opts;
    assert(dryexec_trial_options_init(&opts, sizeof(opts)) == DRYEXEC_STATUS_OK);
    opts.workspace_dir = ws;
    opts.argv = fail_argv;
    opts.argc = 3;

    DryexecTrial *trial = NULL;
    DryexecError *err = NULL;
    assert(dryexec_trial_run(&opts, &trial, &err) == DRYEXEC_STATUS_OK);
    assert(dryexec_trial_exit_code(trial) == 1);
    assert(dryexec_trial_decision_choice(trial) == DRYEXEC_CHOICE_BLOCKED);
    assert(dryexec_trial_commit(trial, DRYEXEC_COMMIT_AUTHORIZATION_APPROVE_ESCALATED, &err) ==
           DRYEXEC_STATUS_ESCALATION_REQUIRED);
    dryexec_error_free(err);
    err = NULL;
    dryexec_trial_free(trial);
    char *val = read_file_alloc(p_file, NULL);
    assert(strcmp(val, "base") == 0);
    free(val);

    /* 2. High-risk ALLOWED + ESCALATE refuses NORMAL, succeeds on APPROVE_ESCALATED */
    const char *esc_argv[] = {"/bin/sh", "-c", "printf 1234567890 > f.txt"};
    opts.argv = esc_argv;
    opts.max_mutated_bytes = 12; /* 10/12 * 0.5 + 0 = 0.41 < 0.5 unless threshold lowered or 11 bytes */
    opts.auto_commit_threshold = 0.1f;
    assert(dryexec_trial_run(&opts, &trial, &err) == DRYEXEC_STATUS_OK);
    assert(dryexec_trial_decision_choice(trial) == DRYEXEC_CHOICE_ALLOWED);
    assert(dryexec_trial_decision_noul(trial) == DRYEXEC_NOUL_ESCALATE);
    assert(dryexec_trial_commit(trial, DRYEXEC_COMMIT_AUTHORIZATION_NORMAL, &err) ==
           DRYEXEC_STATUS_ESCALATION_REQUIRED);
    dryexec_error_free(err);
    err = NULL;
    assert(dryexec_trial_commit(trial, DRYEXEC_COMMIT_AUTHORIZATION_APPROVE_ESCALATED, &err) ==
           DRYEXEC_STATUS_OK);
    dryexec_trial_free(trial);
    val = read_file_alloc(p_file, NULL);
    assert(strcmp(val, "1234567890") == 0);
    free(val);
}

static void test_truncation_timeout_limits_and_conflict(void) {
    char ws[256];
    make_tmpdir(ws, "limits");
    char p_big[512], p_stale[512];
    snprintf(p_big, sizeof(p_big), "%s/big.bin", ws);
    snprintf(p_stale, sizeof(p_stale), "%s/stale.txt", ws);

    unsigned char buf[2048];
    memset(buf, 'A', sizeof(buf));
    write_file_bytes(p_big, buf, sizeof(buf));
    write_file_str(p_stale, "v1");

    /* 1. Large file truncation reported truthfully */
    const char *mod_tail[] = {
        "/bin/sh",
        "-c",
        "dd if=/dev/zero of=big.bin bs=1 count=1 seek=1500 conv=notrunc 2>/dev/null",
    };
    DryexecTrialOptions opts;
    assert(dryexec_trial_options_init(&opts, sizeof(opts)) == DRYEXEC_STATUS_OK);
    opts.workspace_dir = ws;
    opts.argv = mod_tail;
    opts.argc = 3;
    opts.max_capture_bytes = 64;

    DryexecTrial *trial = NULL;
    DryexecError *err = NULL;
    assert(dryexec_trial_run(&opts, &trial, &err) == DRYEXEC_STATUS_OK);
    assert(dryexec_trial_fs_mutation_count(trial) == 1);
    assert(dryexec_trial_fs_mutation_original_size(trial, 0) == 2048);
    assert(dryexec_trial_fs_mutation_mutated_size(trial, 0) == 2048);
    assert(dryexec_trial_fs_mutation_captured_original_bytes(trial, 0) == 64);
    assert(dryexec_trial_fs_mutation_captured_mutated_bytes(trial, 0) == 64);
    assert(dryexec_trial_fs_mutation_is_truncated(trial, 0));
    assert(!dryexec_trial_fs_mutation_capture_complete(trial, 0));
    dryexec_trial_free(trial);

    /* 2. Stale workspace conflict detection */
    const char *stale_argv[] = {"/bin/sh", "-c", "printf trial > stale.txt"};
    opts.argv = stale_argv;
    opts.max_capture_bytes = 0;
    assert(dryexec_trial_run(&opts, &trial, &err) == DRYEXEC_STATUS_OK);
    write_file_str(p_stale, "v2"); /* External modification while pending */
    assert(dryexec_trial_commit(trial, DRYEXEC_COMMIT_AUTHORIZATION_NORMAL, &err) ==
           DRYEXEC_STATUS_WORKSPACE_CONFLICT);
    dryexec_error_free(err);
    err = NULL;
    dryexec_trial_free(trial);

    /* 3. Timeout kills execution tree + bounded stdout truncation */
    const char *sleep_argv[] = {"/bin/sh", "-c", "sleep 30 & wait"};
    opts.workspace_dir = NULL;
    opts.argv = sleep_argv;
    opts.timeout_ms = 120;
    assert(dryexec_trial_run(&opts, &trial, &err) == DRYEXEC_STATUS_TIMEOUT);
    assert(trial == NULL);
    dryexec_error_free(err);
    err = NULL;

    const char *spam_argv[] = {
        "/bin/sh",
        "-c",
        "i=0; while [ $i -lt 200 ]; do printf 0123456789; i=$((i+1)); done",
    };
    opts.argv = spam_argv;
    opts.timeout_ms = 5000;
    opts.max_stdout_bytes = 64;
    assert(dryexec_trial_run(&opts, &trial, &err) == DRYEXEC_STATUS_OK);
    size_t out_len = 0;
    const uint8_t *out = dryexec_trial_stdout(trial, &out_len);
    assert(out != NULL && out_len == 64);
    assert(dryexec_trial_stdout_truncated(trial));
    dryexec_trial_free(trial);

    /* 4. Unsupported mandatory security level fails closed */
    const char *true_argv[] = {"/bin/sh", "-c", "true"};
    opts.argv = true_argv;
    opts.minimum_security_level = DRYEXEC_SECURITY_LEVEL_MICROVM;
    assert(dryexec_trial_run(&opts, &trial, &err) == DRYEXEC_STATUS_ISOLATION_SETUP);
    dryexec_error_free(err);
    err = NULL;
}

typedef struct {
    uint32_t abi_version;
    uint32_t struct_size;
    const char *workspace_dir;
    const char *const *argv;
    size_t argc;
    uint64_t max_mutated_bytes;
    uint64_t max_network_calls;
} LegacyV1Options;

static void test_abi_compat_recovery_and_repeat_loop(void) {
    /* 1. Older smaller v1 client struct works seamlessly */
    LegacyV1Options legacy;
    memset(&legacy, 0, sizeof(legacy));
    legacy.abi_version = DRYEXEC_ABI_VERSION;
    legacy.struct_size = (uint32_t)sizeof(legacy);
    const char *argv[] = {"/bin/sh", "-c", "printf ok"};
    legacy.argv = argv;
    legacy.argc = 3;
    legacy.max_mutated_bytes = 1048576;
    legacy.max_network_calls = 16;

    DryexecTrial *trial = NULL;
    DryexecError *err = NULL;
    assert(dryexec_trial_run((const DryexecTrialOptions *)&legacy, &trial, &err) ==
           DRYEXEC_STATUS_OK);
    assert(dryexec_trial_exit_code(trial) == 0);
    dryexec_trial_free(trial);

    /* 2. Bad ABI / struct_size rejected */
    legacy.abi_version = 99;
    assert(dryexec_trial_run((const DryexecTrialOptions *)&legacy, &trial, &err) ==
           DRYEXEC_STATUS_ABI_MISMATCH);
    dryexec_error_free(err);
    err = NULL;

    /* 3. Journal recovery on simulated interrupted commit */
    char ws[256];
    make_tmpdir(ws, "recov");
    char p_target[512], j_dir[512];
    char j_manifest[1024], j_bak[1024];
    snprintf(p_target, sizeof(p_target), "%s/data.txt", ws);
    snprintf(j_dir, sizeof(j_dir), "%s/.dex_journal_crash", ws);
    snprintf(j_manifest, sizeof(j_manifest), "%s/journal.manifest", j_dir);
    snprintf(j_bak, sizeof(j_bak), "%s/bak_0", j_dir);
    assert(mkdir(j_dir, 0755) == 0);
    write_file_str(j_bak, "original");
    write_file_str(p_target, "corrupted_partial");

    /* hex("data.txt") = 646174612e747874 */
    FILE *mf = fopen(j_manifest, "wb");
    assert(mf != NULL);
    fprintf(mf, "DRYEXEC_JOURNAL_V1\nWORKSPACE_HEX=2f\nSTATUS=PREPARED\nBACKUP 646174612e747874 bak_0\n");
    assert(fclose(mf) == 0);

    size_t rec_count = 0;
    assert(dryexec_recover_workspace_journals(ws, &rec_count, &err) == DRYEXEC_STATUS_OK);
    assert(rec_count == 1);
    char *restored = read_file_alloc(p_target, NULL);
    assert(strcmp(restored, "original") == 0);
    free(restored);
    assert(!file_exists(j_dir));

    /* 4. Repeated run/free cycles without leaks or temp exhaustion */
    DryexecTrialOptions opts;
    assert(dryexec_trial_options_init(&opts, sizeof(opts)) == DRYEXEC_STATUS_OK);
    opts.argv = argv;
    opts.argc = 3;
    for (int i = 0; i < 25; i++) {
        assert(dryexec_trial_run(&opts, &trial, &err) == DRYEXEC_STATUS_OK);
        dryexec_trial_free(trial);
    }

    /* Null-safe free no-ops */
    dryexec_trial_free(NULL);
    dryexec_error_free(NULL);
    dryexec_string_free(NULL);
}

int main(void) {
    assert(dryexec_abi_version() == DRYEXEC_ABI_VERSION);
    assert(dryexec_version() != NULL);

    DryexecCapabilities caps = dryexec_capabilities();
    assert(caps.abi_version == DRYEXEC_ABI_VERSION);
    assert(caps.max_security_level >= DRYEXEC_SECURITY_LEVEL_PROCESS);

    test_workspace_commit_and_rollback();
    test_escalation_and_prohibition_gates();
    test_truncation_timeout_limits_and_conflict();
    test_abi_compat_recovery_and_repeat_loop();

    printf("libdryexec C99 suite: all assertions passed.\n");
    return 0;
}
