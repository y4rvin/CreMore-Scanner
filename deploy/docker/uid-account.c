/*
 * 실행 uid의 계정 대리(svn+ssh 세션의 svn·ssh에만 LD_PRELOAD로 붙는다).
 *
 * ssh는 자기 uid의 계정이 계정 목록(/etc/passwd)에 없으면 시작하지 않는다. 이미지에는 65532만 있어, uid를 바꾼 설치
 * (Compose의 CREMORE_UID, uid를 임의로 주는 Kubernetes)에서는 svn+ssh가 열리지 않는다. 여기서는 원래 함수가 찾지 못했을 때
 * 지금 uid 하나의 계정만 대신 답한다(이름 cremore, 홈은 HOME = 세션 설정 폴더). 다른 uid·이름은 원래 함수 그대로다.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const char NAME[] = "cremore";
static const char SHELL[] = "/sbin/nologin";

typedef struct passwd *(*by_uid)(uid_t);
typedef struct passwd *(*by_name)(const char *);
typedef int (*by_uid_r)(uid_t, struct passwd *, char *, size_t, struct passwd **);
typedef int (*by_name_r)(const char *, struct passwd *, char *, size_t, struct passwd **);

/* 지금 uid의 계정을 buf에 채운다(0, 자리가 모자라면 ERANGE) */
static int fill(struct passwd *out, char *buf, size_t size) {
    const char *home = getenv("HOME");
    if (home == NULL || home[0] != '/') {
        home = "/";
    }
    size_t home_size = strlen(home) + 1;
    if (sizeof NAME + 2 + 1 + home_size + sizeof SHELL > size) {
        return ERANGE;
    }
    char *at = buf;
    out->pw_name = memcpy(at, NAME, sizeof NAME);
    at += sizeof NAME;
    out->pw_passwd = memcpy(at, "x", 2);
    at += 2;
    out->pw_gecos = at;
    *at++ = '\0';
    out->pw_dir = memcpy(at, home, home_size);
    at += home_size;
    out->pw_shell = memcpy(at, SHELL, sizeof SHELL);
    out->pw_uid = getuid();
    out->pw_gid = getgid();
    return 0;
}

/* 원래 함수로 지금 uid의 계정이 없는가 */
static int missing(void) {
    static by_uid_r real;
    if (real == NULL) {
        real = (by_uid_r)dlsym(RTLD_NEXT, "getpwuid_r");
    }
    struct passwd entry, *found = NULL;
    char buf[1024];
    return real != NULL && real(getuid(), &entry, buf, sizeof buf, &found) == 0 && found == NULL;
}

static struct passwd shared;
static char shared_buf[4096 + 64];

struct passwd *getpwuid(uid_t uid) {
    static by_uid real;
    if (real == NULL) {
        real = (by_uid)dlsym(RTLD_NEXT, "getpwuid");
    }
    struct passwd *found = real != NULL ? real(uid) : NULL;
    if (found != NULL || uid != getuid()) {
        return found;
    }
    return fill(&shared, shared_buf, sizeof shared_buf) == 0 ? &shared : NULL;
}

int getpwuid_r(uid_t uid, struct passwd *pwd, char *buf, size_t size, struct passwd **result) {
    static by_uid_r real;
    if (real == NULL) {
        real = (by_uid_r)dlsym(RTLD_NEXT, "getpwuid_r");
    }
    *result = NULL;
    int rc = real != NULL ? real(uid, pwd, buf, size, result) : 0;
    if (rc != 0 || *result != NULL || uid != getuid()) {
        return rc;
    }
    rc = fill(pwd, buf, size);
    *result = rc == 0 ? pwd : NULL;
    return rc;
}

struct passwd *getpwnam(const char *name) {
    static by_name real;
    if (real == NULL) {
        real = (by_name)dlsym(RTLD_NEXT, "getpwnam");
    }
    struct passwd *found = real != NULL ? real(name) : NULL;
    if (found != NULL || strcmp(name, NAME) != 0 || !missing()) {
        return found;
    }
    return fill(&shared, shared_buf, sizeof shared_buf) == 0 ? &shared : NULL;
}

int getpwnam_r(const char *name, struct passwd *pwd, char *buf, size_t size, struct passwd **result) {
    static by_name_r real;
    if (real == NULL) {
        real = (by_name_r)dlsym(RTLD_NEXT, "getpwnam_r");
    }
    *result = NULL;
    int rc = real != NULL ? real(name, pwd, buf, size, result) : 0;
    if (rc != 0 || *result != NULL || strcmp(name, NAME) != 0 || !missing()) {
        return rc;
    }
    rc = fill(pwd, buf, size);
    *result = rc == 0 ? pwd : NULL;
    return rc;
}
