#include <jni.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <stdio.h>
#include <sys/wait.h>

extern char **environ;

/* Best-effort write of a whole line from the forked child (no stdio). */
static void child_write_line(int fd, const char *msg) {
    size_t len = strlen(msg);
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, msg + off, len - off);
        if (n <= 0) break;
        off += (size_t) n;
    }
}

/* Fork children; optionally dup2(fd -> keepFd) so a child binary can use fd://3,
   optionally append stdout/stderr to logPath. Parent gets child pid back.
   If execve fails the child writes the errno line to the log (fd 2 is already
   redirected there) and exits 127, so the failure is visible in the app log. */
JNIEXPORT jint JNICALL Java_com_mucahit_minapronet_NativeExec_execWithFd(
        JNIEnv *env, jclass clazz, jint fd, jstring path, jobjectArray args,
        jint keepFd, jstring logPath) {
    (void) clazz;
    const char *pathStr = (*env)->GetStringUTFChars(env, path, NULL);
    if (!pathStr) return -1;
    int argc = (*env)->GetArrayLength(env, args);
    char **argv = (char **) calloc(argc + 1, sizeof(char *));
    if (!argv) { (*env)->ReleaseStringUTFChars(env, path, pathStr); return -1; }
    const char **tmp = (const char **) calloc(argc, sizeof(char *));
    for (int i = 0; i < argc; i++) {
        jstring s = (jstring) (*env)->GetObjectArrayElement(env, args, i);
        tmp[i] = (*env)->GetStringUTFChars(env, s, NULL);
        argv[i] = (char *) tmp[i];
        (*env)->DeleteLocalRef(env, s);
    }
    argv[argc] = NULL;
    const char *logStr = logPath ? (*env)->GetStringUTFChars(env, logPath, NULL) : NULL;

    pid_t pid = fork();
    if (pid == 0) {
        if (keepFd >= 3 && fd >= 0) {
            dup2(fd, keepFd);
            fcntl(keepFd, F_SETFD, 0);
        }
        int logfd = -1;
        if (logStr && logStr[0] != '\0') {
            logfd = open(logStr, O_WRONLY | O_CREAT | O_APPEND, 0644);
            if (logfd >= 0) { dup2(logfd, 1); dup2(logfd, 2); }
        }
        for (int i = 3; i < 1024; i++) {
            if (i != (int) keepFd && i != logfd) close(i);
        }
        execve(pathStr, argv, environ);
        int e = errno;
        char errbuf[128];
        errbuf[0] = '\0';
        strerror_r(e, errbuf, sizeof(errbuf));
        char buf[320];
        int n = snprintf(buf, sizeof(buf),
                         "HATA(cekirdek): execve basarisiz errno=%d (%s) path=%s\n",
                         e, errbuf, pathStr ? pathStr : "?");
        if (n > 0) child_write_line(2, buf);
        _exit(127);
    }
    for (int i = 0; i < argc; i++) {
        jstring s = (jstring) (*env)->GetObjectArrayElement(env, args, i);
        if (s) { (*env)->ReleaseStringUTFChars(env, s, tmp[i]); (*env)->DeleteLocalRef(env, s); }
    }
    free(tmp); free(argv);
    (*env)->ReleaseStringUTFChars(env, path, pathStr);
    if (logPath && logStr) (*env)->ReleaseStringUTFChars(env, logPath, logStr);
    return (jint) pid;
}

/* Non-blocking child status check.
   Returns 1 if the child has exited (outStatus[0] = exit code when >= 0,
   or -signal when killed by a signal), 0 if it is still running,
   -1 if it is not our child / was already reaped / other error. */
JNIEXPORT jint JNICALL Java_com_mucahit_minapronet_NativeExec_pollExit(
        JNIEnv *env, jclass clazz, jint pid, jintArray outStatus) {
    (void) clazz;
    if (pid <= 0) return -1;
    int st = 0;
    pid_t r = waitpid((pid_t) pid, &st, WNOHANG);
    if (r == 0) return 0;
    if (r < 0) return -1;
    int code;
    if (WIFEXITED(st)) code = WEXITSTATUS(st);
    else if (WIFSIGNALED(st)) code = -WTERMSIG(st);
    else code = -999;
    if (outStatus && (*env)->GetArrayLength(env, outStatus) >= 1) {
        jint v = (jint) code;
        (*env)->SetIntArrayRegion(env, outStatus, 0, 1, &v);
    }
    return 1;
}
