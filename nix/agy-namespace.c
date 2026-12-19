// agy-namespace starts Google's Antigravity CLI (agy) in a private mount
// namespace whose /etc/hosts sends the Google hosts agy calls directly,
// bypassing the CLIProxyAPI relay, to the loopback address (the list is in
// nix/agy-module.nix): its telemetry host, which terminal agy cannot switch off, and
// aicode.googleapis.com, which answers agy's placeholder login with a 401
// that makes agy discard it.
//
// When AGY_PLACEHOLDER_SRC and AGY_PLACEHOLDER_DST are set (during a zero-
// interruption cutover while older unwrapped agy instances still share a real
// Google login on disk), agy-namespace also bind-mounts the placeholder login
// over antigravity-oauth-token strictly inside the private mount namespace.
// Both paths are verified to be regular, caller-owned files inside the
// caller's /etc/passwd home directory with exact expected filenames.
//
// It runs from a NixOS security.wrappers entry that holds only CAP_SYS_ADMIN,
// which that wrapper passes on as an ambient capability. The capability is
// used for the mounts below and then dropped from every set before agy
// starts, so agy and everything it runs are ordinary processes of the calling
// user: the same user and groups, no user namespace, and setuid programs such
// as sudo work as usual.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/capability.h>
#include <pwd.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#if !defined(AGY_PROGRAM) || !defined(AGY_HOSTS) || !defined(AGY_EMPTY_DIR)
#error AGY_PROGRAM, AGY_HOSTS and AGY_EMPTY_DIR must be defined at build time
#endif

static void fail(const char *what) {
    fprintf(stderr, "agy: %s: %s\n", what, strerror(errno));
    exit(126);
}

static void resolve_user_regular_file(
    const char *input,
    uid_t uid,
    const char *home_real,
    size_t home_len,
    const char *suffix,
    char out[PATH_MAX]
) {
    if (input[0] != '/') {
        errno = EINVAL;
        fail("validating placeholder path");
    }
    int fd = open(input, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        fail("opening placeholder path");
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        close(fd);
        fail("inspecting placeholder path");
    }
    if (!S_ISREG(st.st_mode) || st.st_uid != uid) {
        close(fd);
        errno = EPERM;
        fail("validating placeholder owner");
    }
    if (realpath(input, out) == NULL) {
        close(fd);
        fail("resolving placeholder path");
    }
    if (strncmp(out, home_real, home_len) != 0 || out[home_len] != '/') {
        close(fd);
        errno = EPERM;
        fail("validating placeholder home prefix");
    }
    size_t out_len = strlen(out);
    size_t suf_len = strlen(suffix);
    if (out_len <= suf_len || strcmp(out + out_len - suf_len, suffix) != 0) {
        close(fd);
        errno = EPERM;
        fail("validating placeholder filename");
    }
    struct stat st_resolved;
    if (lstat(out, &st_resolved) != 0) {
        close(fd);
        fail("verifying resolved placeholder path");
    }
    if (!S_ISREG(st_resolved.st_mode) || st_resolved.st_uid != uid ||
        st_resolved.st_dev != st.st_dev || st_resolved.st_ino != st.st_ino) {
        close(fd);
        errno = EPERM;
        fail("verifying placeholder identity");
    }
    close(fd);
}

static void mount_placeholder_login(void) {
    const char *src_env = getenv("AGY_PLACEHOLDER_SRC");
    const char *dst_env = getenv("AGY_PLACEHOLDER_DST");
    if (src_env == NULL || *src_env == '\0' || dst_env == NULL || *dst_env == '\0') {
        unsetenv("AGY_PLACEHOLDER_SRC");
        unsetenv("AGY_PLACEHOLDER_DST");
        return;
    }

    char src_copy[PATH_MAX];
    char dst_copy[PATH_MAX];
    if (strlen(src_env) >= sizeof src_copy || strlen(dst_env) >= sizeof dst_copy) {
        errno = ENAMETOOLONG;
        fail("reading placeholder paths");
    }
    strcpy(src_copy, src_env);
    strcpy(dst_copy, dst_env);
    unsetenv("AGY_PLACEHOLDER_SRC");
    unsetenv("AGY_PLACEHOLDER_DST");

    uid_t uid = getuid();
    struct passwd *pw = getpwuid(uid);
    if (pw == NULL || pw->pw_dir == NULL || pw->pw_dir[0] != '/') {
        errno = EINVAL;
        fail("resolving user home directory");
    }
    char home_real[PATH_MAX];
    if (realpath(pw->pw_dir, home_real) == NULL) {
        fail("resolving user home directory");
    }
    size_t home_len = strlen(home_real);
    while (home_len > 1 && home_real[home_len - 1] == '/') {
        home_real[--home_len] = '\0';
    }
    if (home_len <= 1) {
        errno = EPERM;
        fail("validating user home directory");
    }

    char src_real[PATH_MAX];
    char dst_real[PATH_MAX];
    resolve_user_regular_file(src_copy, uid, home_real, home_len, "/agy-placeholder-login", src_real);
    resolve_user_regular_file(dst_copy, uid, home_real, home_len, "/antigravity-oauth-token", dst_real);

    if (mount(src_real, dst_real, NULL, MS_BIND, NULL) != 0) {
        fail("overlaying placeholder login");
    }
}

static void drop_capabilities(void) {
    if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0) {
        fail("clearing ambient capabilities");
    }
    struct __user_cap_header_struct header = {
        .version = _LINUX_CAPABILITY_VERSION_3,
        .pid = 0,
    };
    struct __user_cap_data_struct data[_LINUX_CAPABILITY_U32S_3];
    memset(data, 0, sizeof data);
    if (syscall(SYS_capset, &header, data) != 0) {
        fail("dropping capabilities");
    }
}

int main(int argc, char **argv) {
    (void)argc;
    if (unshare(CLONE_NEWNS) != 0) {
        fail("creating a mount namespace");
    }
    // Keep receiving the host's mount changes, but never send ours back.
    if (mount(NULL, "/", NULL, MS_REC | MS_SLAVE, NULL) != 0) {
        fail("detaching the mount namespace");
    }
    if (mount(AGY_HOSTS, "/etc/hosts", NULL, MS_BIND, NULL) != 0) {
        fail("replacing /etc/hosts");
    }
    // nscd answers host lookups from the real /etc/hosts. Hiding its socket
    // makes lookups read the replacement instead.
    struct stat st;
    if (stat("/run/nscd", &st) == 0 && S_ISDIR(st.st_mode)) {
        if (mount(AGY_EMPTY_DIR, "/run/nscd", NULL, MS_BIND, NULL) != 0) {
            fail("hiding nscd");
        }
    }
    mount_placeholder_login();
    drop_capabilities();
    argv[0] = "agy";
    execv(AGY_PROGRAM, argv);
    fail("starting agy");
    return 126;
}
