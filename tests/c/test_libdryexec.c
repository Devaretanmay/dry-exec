#define _POSIX_C_SOURCE 200809L

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "dryexec.h"

/* Always active regardless of NDEBUG so release builds retain verification checks. */
#define CHECK(expr)                                                                   \
    do {                                                                              \
        if (!(expr)) {                                                                \
            fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #expr); \
            abort();                                                                  \
        }                                                                             \
    } while (0)

static void write_file_str(const char *path, const char *content) {
    FILE *f = fopen(path, "wb");
    CHECK(f != NULL);
    size_t len = strlen(content);
    CHECK(fwrite(content, 1, len, f) == len);
    CHECK(fclose(f) == 0);
}

static void write_file_bytes(const char *path, const unsigned char *data, size_t len) {
    FILE *f = fopen(path, "wb");
    CHECK(f != NULL);
    CHECK(fwrite(data, 1, len, f) == len);
    CHECK(fclose(f) == 0);
}

static char *read_file_alloc(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    CHECK(f != NULL);
    CHECK(fseek(f, 0, SEEK_END) == 0);
    long sz = ftell(f);
    CHECK(sz >= 0);
    CHECK(fseek(f, 0, SEEK_SET) == 0);
    char *buf = (char *)malloc((size_t)sz + 1);
    CHECK(buf != NULL);
    size_t n = fread(buf, 1, (size_t)sz, f);
    CHECK(n == (size_t)sz);
    buf[n] = '\0';
    CHECK(fclose(f) == 0);
    if (out_len) {
        *out_len = n;
    }
    return buf;
}

static int file_exists(const char *path) {
    struct stat st;
    return lstat(path, &st) == 0;
}

static void remove_tree(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        return;
    }
    if (S_ISDIR(st.st_mode)) {
        DIR *dir = opendir(path);
        if (dir) {
            struct dirent *ent;
            while ((ent = readdir(dir)) != NULL) {
                if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
                    continue;
                }
                char child[1024];
                int n = snprintf(child, sizeof(child), "%s/%s", path, ent->d_name);
                CHECK(n > 0 && (size_t)n < sizeof(child));
                remove_tree(child);
            }
            closedir(dir);
        }
        rmdir(path);
    } else {
        unlink(path);
    }
}

static int g_dir_seq = 0;

static void make_tmpdir(char *tmpl, const char *tag) {
    for (int attempt = 0; attempt < 32; attempt++) {
        int n = snprintf(tmpl, 256, "/tmp/libdryexec_%s_%ld_%d", tag, (long)getpid(), g_dir_seq++);
        CHECK(n > 0 && n < 256);
        if (mkdir(tmpl, 0755) == 0) {
            return;
        }
        CHECK(errno == EEXIST);
    }
    CHECK(0 && "failed to allocate unique temp directory");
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
    CHECK(dryexec_trial_options_init(&opts, sizeof(opts)) == DRYEXEC_STATUS_OK);
    opts.workspace_dir = ws;
    opts.argv = argv;
    opts.argc = 3;

    DryexecTrial *trial = NULL;
    DryexecError *err = NULL;
    CHECK(dryexec_trial_run(&opts, &trial, &err) == DRYEXEC_STATUS_OK);
    CHECK(err == NULL);
    CHECK(trial != NULL);
    CHECK(dryexec_trial_state(trial) == DRYEXEC_TRIAL_STATE_PENDING_REVIEW);
    CHECK(dryexec_trial_exit_code(trial) == 0);
    CHECK(dryexec_trial_duration_nanos(NULL) == 0);
    CHECK(dryexec_trial_duration_nanos(trial) > 0);
    CHECK(dryexec_trial_schema_breaches(trial) == 0);
    CHECK(dryexec_trial_network_count(trial) == 0);

    /* Original workspace untouched while awaiting decision */
    char *pre = read_file_alloc(p_state, NULL);
    CHECK(strcmp(pre, "before") == 0);
    free(pre);
    CHECK(file_exists(p_keep));
    CHECK(!file_exists(p_created));

    size_t count = dryexec_trial_fs_mutation_count(trial);
    CHECK(count >= 3);
    int seen_mod = 0, seen_created = 0, seen_deleted = 0;
    for (size_t i = 0; i < count; i++) {
        DryexecFsMutationKind kind = dryexec_trial_fs_mutation_kind(trial, i);
        const char *path = dryexec_trial_fs_mutation_path(trial, i);
        CHECK(path != NULL);
        if (strcmp(path, "state.txt") == 0 && kind == DRYEXEC_FS_MUTATION_KIND_MODIFIED) {
            seen_mod = 1;
            CHECK(dryexec_trial_fs_mutation_original_size(trial, i) == 6);
            CHECK(dryexec_trial_fs_mutation_mutated_size(trial, i) == 5);
            CHECK(dryexec_trial_fs_mutation_capture_complete(trial, i));
            CHECK(!dryexec_trial_fs_mutation_is_truncated(trial, i));
            CHECK(dryexec_trial_fs_mutation_delta_count(trial, i) >= 1);
            size_t off = 99;
            const uint8_t *op = NULL, *mp = NULL;
            size_t ol = 0, ml = 0;
            CHECK(dryexec_trial_fs_mutation_delta(trial, i, 0, &off, &op, &ol, &mp, &ml));
            CHECK(off == 0 && ol == 6 && ml == 5);
            CHECK(memcmp(op, "before", 6) == 0 && memcmp(mp, "after", 5) == 0);
            uint8_t sha_orig[32], sha_mut[32];
            CHECK(dryexec_trial_fs_mutation_original_sha256(trial, i, sha_orig));
            CHECK(dryexec_trial_fs_mutation_mutated_sha256(trial, i, sha_mut));
            CHECK(memcmp(sha_orig, sha_mut, 32) != 0);
        } else if (strcmp(path, "created.txt") == 0 && kind == DRYEXEC_FS_MUTATION_KIND_CREATED) {
            uint64_t fsz = 0;
            uint32_t mode = 0;
            CHECK(dryexec_trial_fs_mutation_size(trial, i, &fsz) && fsz == 7);
            CHECK(dryexec_trial_fs_mutation_mode(trial, i, &mode) && mode != 0);
            CHECK(!dryexec_trial_fs_mutation_is_hazard(trial, i));
            seen_created = 1;
        } else if (strcmp(path, "keep.txt") == 0 && kind == DRYEXEC_FS_MUTATION_KIND_DELETED) {
            seen_deleted = 1;
        }
    }
    CHECK(seen_mod && seen_created && seen_deleted);

    /* Invalid index handling */
    CHECK(dryexec_trial_fs_mutation_kind(trial, 999) == DRYEXEC_FS_MUTATION_KIND_INVALID);
    CHECK(dryexec_trial_fs_mutation_path(trial, 999) == NULL);

    CHECK(dryexec_trial_commit(trial, DRYEXEC_COMMIT_AUTHORIZATION_NORMAL, &err) == DRYEXEC_STATUS_OK);
    CHECK(dryexec_trial_state(trial) == DRYEXEC_TRIAL_STATE_COMMITTED);

    char *post_state = read_file_alloc(p_state, NULL);
    char *post_created = read_file_alloc(p_created, NULL);
    CHECK(strcmp(post_state, "after") == 0);
    CHECK(strcmp(post_created, "created") == 0);
    CHECK(!file_exists(p_keep));
    free(post_state);
    free(post_created);
    dryexec_trial_free(trial);

    /* Separate rollback trial leaves original intact and blocks post-rollback commit */
    const char *rb_argv[] = {"/bin/sh", "-c", "printf discard > state.txt"};
    opts.argv = rb_argv;
    opts.argc = 3;
    CHECK(dryexec_trial_run(&opts, &trial, &err) == DRYEXEC_STATUS_OK);
    CHECK(dryexec_trial_rollback(trial, &err) == DRYEXEC_STATUS_OK);
    CHECK(dryexec_trial_state(trial) == DRYEXEC_TRIAL_STATE_ROLLED_BACK);
    CHECK(dryexec_trial_commit(trial, DRYEXEC_COMMIT_AUTHORIZATION_NORMAL, &err) ==
          DRYEXEC_STATUS_INVALID_STATE);
    CHECK(dryexec_error_code(err) == DRYEXEC_STATUS_INVALID_STATE);
    CHECK(strlen(dryexec_error_message(err)) > 0);
    dryexec_error_free(err);
    err = NULL;

    post_state = read_file_alloc(p_state, NULL);
    CHECK(strcmp(post_state, "after") == 0);
    free(post_state);
    dryexec_trial_free(trial);
    remove_tree(ws);
}

static void test_escalation_and_prohibition_gates(void) {
    char ws[256];
    make_tmpdir(ws, "gates");
    char p_file[512];
    snprintf(p_file, sizeof(p_file), "%s/f.txt", ws);
    write_file_str(p_file, "base");

    /* Blocked non-zero exit refuses both NORMAL and APPROVE_ESCALATED */
    const char *fail_argv[] = {"/bin/sh", "-c", "printf err_msg >&2; printf bad > f.txt; exit 1"};
    DryexecTrialOptions opts;
    CHECK(dryexec_trial_options_init(&opts, sizeof(opts)) == DRYEXEC_STATUS_OK);
    opts.workspace_dir = ws;
    opts.argv = fail_argv;
    opts.argc = 3;

    DryexecTrial *trial = NULL;
    DryexecError *err = NULL;
    CHECK(dryexec_trial_run(&opts, &trial, &err) == DRYEXEC_STATUS_OK);
    CHECK(dryexec_trial_exit_code(trial) == 1);
    size_t err_len = 0;
    const uint8_t *err_bytes = dryexec_trial_stderr(trial, &err_len);
    CHECK(err_bytes != NULL && err_len == 7 && memcmp(err_bytes, "err_msg", 7) == 0);
    CHECK(dryexec_trial_decision_choice(trial) == DRYEXEC_CHOICE_BLOCKED);
    CHECK(dryexec_trial_commit(trial, DRYEXEC_COMMIT_AUTHORIZATION_APPROVE_ESCALATED, &err) ==
          DRYEXEC_STATUS_ESCALATION_REQUIRED);
    dryexec_error_free(err);
    err = NULL;
    dryexec_trial_free(trial);
    char *val = read_file_alloc(p_file, NULL);
    CHECK(strcmp(val, "base") == 0);
    free(val);

    /* High-risk ALLOWED + ESCALATE refuses NORMAL, succeeds on APPROVE_ESCALATED */
    const char *esc_argv[] = {"/bin/sh", "-c", "printf 1234567890 > f.txt"};
    opts.argv = esc_argv;
    opts.max_mutated_bytes = 12;
    opts.auto_commit_threshold = 0.1f;
    CHECK(dryexec_trial_run(&opts, &trial, &err) == DRYEXEC_STATUS_OK);
    CHECK(dryexec_trial_decision_choice(trial) == DRYEXEC_CHOICE_ALLOWED);
    CHECK(dryexec_trial_decision_noul(trial) == DRYEXEC_NOUL_ESCALATE);
    CHECK(dryexec_trial_commit(trial, DRYEXEC_COMMIT_AUTHORIZATION_NORMAL, &err) ==
          DRYEXEC_STATUS_ESCALATION_REQUIRED);
    dryexec_error_free(err);
    err = NULL;
    CHECK(dryexec_trial_commit(trial, DRYEXEC_COMMIT_AUTHORIZATION_APPROVE_ESCALATED, &err) ==
          DRYEXEC_STATUS_OK);
    dryexec_trial_free(trial);
    val = read_file_alloc(p_file, NULL);
    CHECK(strcmp(val, "1234567890") == 0);
    free(val);
    remove_tree(ws);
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

    /* Large file truncation reported accurately */
    const char *mod_tail[] = {
        "/bin/sh",
        "-c",
        "dd if=/dev/zero of=big.bin bs=1 count=1 seek=1500 conv=notrunc 2>/dev/null",
    };
    DryexecTrialOptions opts;
    CHECK(dryexec_trial_options_init(&opts, sizeof(opts)) == DRYEXEC_STATUS_OK);
    opts.workspace_dir = ws;
    opts.argv = mod_tail;
    opts.argc = 3;
    opts.max_capture_bytes = 64;

    DryexecTrial *trial = NULL;
    DryexecError *err = NULL;
    CHECK(dryexec_trial_run(&opts, &trial, &err) == DRYEXEC_STATUS_OK);
    CHECK(dryexec_trial_fs_mutation_count(trial) == 1);
    CHECK(dryexec_trial_fs_mutation_original_size(trial, 0) == 2048);
    CHECK(dryexec_trial_fs_mutation_mutated_size(trial, 0) == 2048);
    CHECK(dryexec_trial_fs_mutation_captured_original_bytes(trial, 0) == 64);
    CHECK(dryexec_trial_fs_mutation_captured_mutated_bytes(trial, 0) == 64);
    CHECK(dryexec_trial_fs_mutation_is_truncated(trial, 0));
    CHECK(!dryexec_trial_fs_mutation_capture_complete(trial, 0));
    dryexec_trial_free(trial);

    /* Stale workspace conflict detection */
    const char *stale_argv[] = {"/bin/sh", "-c", "printf trial > stale.txt"};
    opts.argv = stale_argv;
    opts.max_capture_bytes = 0;
    CHECK(dryexec_trial_run(&opts, &trial, &err) == DRYEXEC_STATUS_OK);
    write_file_str(p_stale, "v2");
    CHECK(dryexec_trial_commit(trial, DRYEXEC_COMMIT_AUTHORIZATION_NORMAL, &err) ==
          DRYEXEC_STATUS_WORKSPACE_CONFLICT);
    dryexec_error_free(err);
    err = NULL;
    dryexec_trial_free(trial);
    remove_tree(ws);

    /* Timeout kills execution tree + bounded stdout truncation */
    const char *sleep_argv[] = {"/bin/sh", "-c", "sleep 30 & wait"};
    opts.workspace_dir = NULL;
    opts.argv = sleep_argv;
    opts.timeout_ms = 120;
    CHECK(dryexec_trial_run(&opts, &trial, &err) == DRYEXEC_STATUS_TIMEOUT);
    CHECK(trial == NULL);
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
    CHECK(dryexec_trial_run(&opts, &trial, &err) == DRYEXEC_STATUS_OK);
    size_t out_len = 0;
    const uint8_t *out = dryexec_trial_stdout(trial, &out_len);
    CHECK(out != NULL && out_len == 64);
    CHECK(dryexec_trial_stdout_truncated(trial));
    dryexec_trial_free(trial);

    /* Unsupported mandatory security level fails closed */
    const char *true_argv[] = {"/bin/sh", "-c", "true"};
    opts.argv = true_argv;
    opts.minimum_security_level = DRYEXEC_SECURITY_LEVEL_MICROVM;
    CHECK(dryexec_trial_run(&opts, &trial, &err) == DRYEXEC_STATUS_ISOLATION_SETUP);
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
    /* Older smaller v1 client struct works seamlessly */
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
    CHECK(dryexec_trial_run((const DryexecTrialOptions *)&legacy, &trial, &err) ==
          DRYEXEC_STATUS_OK);
    CHECK(dryexec_trial_exit_code(trial) == 0);
    dryexec_trial_free(trial);

    /* Bad ABI version rejected */
    legacy.abi_version = 99;
    CHECK(dryexec_trial_run((const DryexecTrialOptions *)&legacy, &trial, &err) ==
          DRYEXEC_STATUS_ABI_MISMATCH);
    dryexec_error_free(err);
    err = NULL;

    /* Journal recovery on simulated interrupted commit */
    char ws[256];
    make_tmpdir(ws, "recov");
    char p_target[512], j_dir[512];
    char j_manifest[1024], j_bak[1024];
    snprintf(p_target, sizeof(p_target), "%s/data.txt", ws);
    snprintf(j_dir, sizeof(j_dir), "%s/.dex_journal_crash", ws);
    snprintf(j_manifest, sizeof(j_manifest), "%s/journal.manifest", j_dir);
    snprintf(j_bak, sizeof(j_bak), "%s/bak_0", j_dir);
    CHECK(mkdir(j_dir, 0755) == 0);
    write_file_str(j_bak, "original");
    write_file_str(p_target, "corrupted_partial");

    /* hex("data.txt") = 646174612e747874 */
    FILE *mf = fopen(j_manifest, "wb");
    CHECK(mf != NULL);
    fprintf(mf, "DRYEXEC_JOURNAL_V1\nWORKSPACE_HEX=");
    for (const char *p = ws; *p; p++) {
        fprintf(mf, "%02x", (unsigned char)*p);
    }
    fprintf(mf, "\nSTATUS=PREPARED\nBACKUP 646174612e747874 bak_0\n");
    CHECK(fclose(mf) == 0);

    size_t rec_count = 0;
    CHECK(dryexec_recover_workspace_journals(ws, &rec_count, &err) == DRYEXEC_STATUS_OK);
    CHECK(rec_count == 1);
    char *restored = read_file_alloc(p_target, NULL);
    CHECK(strcmp(restored, "original") == 0);
    free(restored);
    CHECK(!file_exists(j_dir));
    remove_tree(ws);

    /* Repeated run/free cycles without leaks or temp exhaustion */
    DryexecTrialOptions opts;
    CHECK(dryexec_trial_options_init(&opts, sizeof(opts)) == DRYEXEC_STATUS_OK);
    opts.argv = argv;
    opts.argc = 3;
    for (int i = 0; i < 25; i++) {
        CHECK(dryexec_trial_run(&opts, &trial, &err) == DRYEXEC_STATUS_OK);
        dryexec_trial_free(trial);
    }

    /* Null-safe getters & free no-ops */
    CHECK(dryexec_error_message(NULL) == NULL);
    dryexec_trial_free(NULL);
    dryexec_error_free(NULL);
    dryexec_string_free(NULL);
}

int main(void) {
    CHECK(dryexec_abi_version() == DRYEXEC_ABI_VERSION);
    CHECK(dryexec_version() != NULL);

    DryexecCapabilities caps = dryexec_capabilities();
    CHECK(caps.abi_version == DRYEXEC_ABI_VERSION);
    CHECK(caps.max_security_level >= DRYEXEC_SECURITY_LEVEL_PROCESS);

    test_workspace_commit_and_rollback();
    test_escalation_and_prohibition_gates();
    test_truncation_timeout_limits_and_conflict();
    test_abi_compat_recovery_and_repeat_loop();

    printf("libdryexec C99 suite: all assertions passed.\n");
    return 0;
}
