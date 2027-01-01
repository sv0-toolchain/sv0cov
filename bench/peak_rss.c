/* SPDX-License-Identifier: MIT OR Apache-2.0
 * SPDX-FileCopyrightText: 2026 Sasank Vishnubhatla
 *
 * peak_rss OUT ARGV...: runs ARGV and writes "<exit code> <ru_maxrss>" to OUT
 * (the exit code is minus the signal number for a killed program).
 *
 * Linux carries the spawning process's peak resident set into the program's
 * ru_maxrss across exec, so a program smaller than its parent reads as large
 * as the parent. This parent is about as small as a C program gets; the
 * Python harness is not (bench/harness.py, CV-428).
 */
#define _DEFAULT_SOURCE
#include <spawn.h>
#include <stdio.h>
#include <sys/resource.h>
#include <sys/wait.h>

extern char **environ;

int main(int argc, char **argv) {
    pid_t pid;
    int status;
    struct rusage usage;
    FILE *out;
    if (argc < 3 || posix_spawnp(&pid, argv[2], NULL, NULL, argv + 2, environ) != 0) return 1;
    if (wait4(pid, &status, 0, &usage) != pid) return 1;
    out = fopen(argv[1], "w");
    if (out == NULL) return 1;
    fprintf(out, "%d %ld\n", WIFEXITED(status) ? WEXITSTATUS(status) : -WTERMSIG(status), usage.ru_maxrss);
    return fclose(out) == 0 ? 0 : 1;
}
