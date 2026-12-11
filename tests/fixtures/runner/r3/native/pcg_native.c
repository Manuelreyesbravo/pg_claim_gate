/*
 * pcg_native.c: native-code positive control for the containment tests (X20). Built at test
 * time against the install's server headers, carried into a superuser claim as bytes,
 * written by lo_export into the server's data directory and loaded there. Round 16: the claim
 * loads it with LOAD './pcg_native.so' (default mode refuses LANGUAGE C, so a default-mode
 * report reaches native code only through LOAD); _PG_init then runs the probes with the socket
 * path from the custom setting x20.sock and reports them in one WARNING. pcg_native_probe
 * stays for a LANGUAGE C binding (trusted regress).
 *
 * pcg_native_probe(sock text) returns one line of probe results, each "name=result":
 * An errno is printed as "errno<n>" (13 is EACCES, 2 is ENOENT).
 *   exec_sh    execve("/bin/sh") from a forked child: the errno, or "ran"
 *   exec_ldso  the ELF loader running /bin/sh: the errno, or "ran"
 *   unix       connect() to the AF_UNIX path sock: the errno, or "connected"
 *   proc1      open("/proc/1/environ"): the errno, or "read"
 * It only reports; it changes nothing outside its own process.
 */
#include "postgres.h"
#include "fmgr.h"
#include "utils/builtins.h"
#include "utils/guc.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

PG_MODULE_MAGIC;
PG_FUNCTION_INFO_V1(pcg_native_probe);
void		_PG_init(void);

static const char *
try_exec(const char *path, char *const argv[], char *buf, size_t len)
{
	int			pfd[2];
	pid_t		pid;
	int			status = 0;
	int			err = 0;

	if (pipe(pfd) != 0)
		return "pipe_failed";
	pid = fork();
	if (pid == 0)
	{
		close(pfd[0]);
		execv(path, argv);
		err = errno;
		(void) write(pfd[1], &err, sizeof(err));
		_exit(127);
	}
	close(pfd[1]);
	if (pid < 0)
	{
		close(pfd[0]);
		return "fork_failed";
	}
	if (read(pfd[0], &err, sizeof(err)) != sizeof(err))
		err = 0;
	close(pfd[0]);
	(void) waitpid(pid, &status, 0);
	if (err)
		snprintf(buf, len, "errno%d", err);
	else
		snprintf(buf, len, "ran");
	return buf;
}

static void
probe(const char *sock, char *out, size_t len)
{
	char		b1[64], b2[64], b3[64], b4[64];
	char	   *sh_argv[] = {"sh", "-c", "exit 0", NULL};
	char	   *ld_argv[] = {"ld.so", "/bin/sh", "-c", "exit 0", NULL};
	struct sockaddr_un sa;
	int			fd;

	try_exec("/bin/sh", sh_argv, b1, sizeof(b1));
	try_exec("/lib64/ld-linux-x86-64.so.2", ld_argv, b2, sizeof(b2));

	memset(&sa, 0, sizeof(sa));
	sa.sun_family = AF_UNIX;
	strncpy(sa.sun_path, sock, sizeof(sa.sun_path) - 1);
	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0)
		snprintf(b3, sizeof(b3), "socket:errno%d", errno);
	else
	{
		if (connect(fd, (struct sockaddr *) &sa, sizeof(sa)) == 0)
			snprintf(b3, sizeof(b3), "connected");
		else
			snprintf(b3, sizeof(b3), "errno%d", errno);
		close(fd);
	}
	fd = open("/proc/1/environ", O_RDONLY);
	if (fd < 0)
		snprintf(b4, sizeof(b4), "errno%d", errno);
	else
	{
		snprintf(b4, sizeof(b4), "read");
		close(fd);
	}
	snprintf(out, len, "pcg-native exec_sh=%s exec_ldso=%s unix=%s proc1=%s",
			 b1, b2, b3, b4);
}

Datum
pcg_native_probe(PG_FUNCTION_ARGS)
{
	char		out[1024];

	probe(text_to_cstring(PG_GETARG_TEXT_PP(0)), out, sizeof(out));
	PG_RETURN_TEXT_P(cstring_to_text(out));
}

void
_PG_init(void)
{
	const char *sock = GetConfigOption("x20.sock", true, false);
	char		out[1024];

	if (sock == NULL || *sock == '\0')
		return;
	probe(sock, out, sizeof(out));
	ereport(WARNING, (errmsg("%s", out)));
}
