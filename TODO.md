###############################################################################################################################
                                                     ODAT
###############################################################################################################################
IDs: BUG-xx = defect, IMP-xx = improvement/refactor, FEAT-xx = new feature. IDs are stable; do not renumber.

-----------
  HIGH
-----------
FEAT-01. Windows reverse shell in the JAVA module (with Powershell) ?
FEAT-02. Executing Code as SYSDBA: "oradebug setmypid", oradebug call system “/bin/touch -f /home/oracle/rds.txt”Function returned 0
	http://blog.red-database-security.com/2011/09/17/disable-auditing-and-running-os-commands-using-oradebug/
	http://www.petefinnigan.com/weblog/archives/00001353.htm
BUG-01. `search --basic-info` crashes (unhandled traceback) when a table query returns a datetime cell.
	texttable._str (texttable.py:383) does str(x.encode('utf-8')) which fails on datetime/bytes; fix: return str(x).
	Repro: 19c (sys.registry$history has dated rows). Data-dependent (empty table => no crash).
BUG-02. (LIMITATION - not fixable by command wrapping) `java --exec` on Windows returns output for
	cmd builtins (echo/dir/type/ver) but NOT for external .exe (whoami/ipconfig/hostname/tasklist):
	they come back EMPTY even with a full path, and even when redirected to a temp file (the output
	never reaches the file). Root cause: the Oracle JVM spawns the external program as a grandchild
	whose stdout handle is not inherited. Proven on 11.1.0.7 / Windows Server 2008.
	Done: A+C (ComSpec + visible empty-output notice). Temp-file redirect was implemented and tested
	-> does NOT help, so it was reverted. Workaround for Windows external commands: use the
	dbmsscheduler or externaltable modules.
FEAT-09. (DONE 2026-12-07) java module: new `--ls <path>` option that lists a remote directory via
	java.io.File (no OS command / no child process), so it works on Windows too (not affected by
	BUG-02). Per-entry attributes are probed independently (name always shown, "?" where a probe is
	not permitted) so it also works for low-privileged users. Tested on ora12/19/21 and Win 11.1.
FEAT-10. (DONE 2026-12-07) java module: new `--upload <localPath> <remotePath>` option that writes a
	local file to the server via java.io.FileOutputStream (no OS command). Sent in hex-encoded chunks
	through bound parameters (callfunc), so no SQL literal-length limit and any file size; hex needs
	no library => works from Oracle 11.1 (Java 1.5) to 21c. Byte-perfect (sha256 verified) on 19c/21c
	(Linux) and 11.1 (Windows), binary + multi-chunk. Needs java.io.FilePermission write; as a
	low-priv user it fails with a clear message giving the exact DBMS_JAVA.GRANT_PERMISSION to run.
	Possible follow-up: optional auto-grant of the write permission (like --allow-sh does for exec).
FEAT-11. (DONE 2026-12-07) java module: new `--download <remotePath> <localPath>` option that reads a
	remote file via java.io.RandomAccessFile (no OS command) and writes it locally. Read in
	hex-encoded chunks returned as a CLOB (per-chunk hex can be 32000 chars, so a VARCHAR2 callfunc
	return overflows with ORA-06502 -> CLOB is used), looping until EOF. Byte-perfect (sha256) on
	19c/21c (Linux) and 11.1 (Windows), binary + multi-chunk + real files (/etc/passwd, win.ini).
	Works read-only even as a low-priv user (read permission is enough). Also a clean alternative to
	the broken utlfile/dbmslob --getFile (see NOTE below).
FEAT-12. (DONE 2026-12-07) java module: new `--info` option that returns system information in one
	output (os.name, os.version, os.arch, user.name, user.home, user.dir, java.version, java.home)
	via java.lang.System.getProperty (no OS command / no child process). Each property is read in its
	own try/catch so one denied PropertyPermission does not abort the rest ("?" is shown). Works on
	Windows too (NOT affected by BUG-02, unlike --exec), and from Oracle 11.1 (Java 1.5) to 21c.
	Tested on ora12/19/21 (Linux) and Win 11.1 (returned "Windows Vista 6.0 / amd64 / java 1.5.0_10").
	Note: on the Oracle JVM user.name/user.home are not populated (come back empty) - shown blank.

FEAT native java.io ideas to code next (same pattern as --ls/--upload/--download/--info: a tiny Java
	class + a PL/SQL function, no OS command / no child process, so they also work on Windows where
	--exec is blind per BUG-02). Each needs the matching java.io.FilePermission (read/write/delete) and
	should print the exact DBMS_JAVA.GRANT_PERMISSION on a SecurityException, like --upload does.
	FEAT-13. `--rm <path>`         delete a remote file or (empty) dir via java.io.File.delete()
	                              (needs FilePermission "delete"); report false vs exception distinctly.
	FEAT-14. `--mkdir <path>`      create a remote directory via File.mkdirs() (needs write perm).
	FEAT-15. `--stat <path>`       one file's metadata via java.io.File: exists, isFile/isDirectory,
	                              length, lastModified, canRead/canWrite/canExecute, absolutePath.
	FEAT-16. `--mv <src> <dst>`    rename/move via File.renameTo() (needs write perm on both).
	FEAT-17. `--find <dir> <name>` recursive search by name via File.listFiles() walk (read perm).
	FEAT-18. `--drives`           list filesystem roots via File.listRoots() (handy on Windows: C:\ D:\).
	FEAT-19. `--sysprops`         dump ALL java.lang.System properties (superset of --info) + env vars
	                              via System.getenv() (one PropertyPermission "*" "read" away).
	FEAT-20. `--fetch-url <url> <remotePath>` download a URL to a remote file via java.net.URL (SSRF /
	                              egress test from the DB host); needs SocketPermission + write perm.
	Candidate: optional auto-grant of the needed FilePermission for write/delete ops (like --allow-sh
	does for exec), so a privileged user can run --upload/--rm/--mkdir/--mv without a manual GRANT.
NOTE (found while testing): utlfile/dbmslob --getFile are LOSSY/broken on some files -> utlfile drops
	lines (UTL_FILE GET_LINE 32767/line limit, ORA-29284 on long lines) and dbmslob tracebacks on
	binary/NUL bytes. Separate from upload. Candidate BUG to triage.

-----------
  MEDIUM
-----------
FEAT-03. To Transfert files via DBMS_SCHEDULER.get_file (http://docs.oracle.com/cd/B28359_01/appdev.111/b28419/d_sched.htm#BABDDBFH)
FEAT-04. Read files with XMLType
FEAT-05. Create files with DBMS_XMLDOM
FEAT-06. Execute system command with PL/SQL native (undocumented)
IMP-01. Create an option for each module to show sql command used by this one. The aim : when the tool can't be used, sql commands generated by the tool can be used.
IMP-02. Catch errors when the credential file given by a user is not good
FEAT-07. Feature for dumping/showing tables or databases (partially implemented)
BUG-04. oradbg module fails on 11.1 (ORA-02065 "illegal option for ALTER SYSTEM" on _oradbg_pathname);
	detect this and report "unsupported on this version" instead of a bare KO.
IMP-03. basic-info: version-gate the 12c+ patch queries so they are not run below 12c
	(dba_registry_sqlpatch => ORA-00942/ORA-19011, dbms_qopatch.GET_OPATCH_LIST => ORA-00904).
IMP-04. Add a requirements.txt (DONE 2026-12-07) and change the shebang #!/usr/bin/python => #!/usr/bin/env python3
	so ./odat.py respects an activated virtualenv (common "ModuleNotFoundError: No module named 'Crypto'").
IMP-05. Guard optional imports like scapy already is (try/except ImportError): libnmap (odat.py, also imported
	twice) and passlib (CVE_XXXX_YYYY.py) so a missing optional dep does not block ODAT startup.

-----------
   LOW
-----------
FEAT-08. To Transfert files via DBMS_FILE_TRANSFER (http://psoug.org/reference/dbms_file_trans.html). Need an Oracle database installed localy because need database link.
IMP-06. Cleanups: replace mutable default args (=[]) with None (Passwords.py, OracleDatabase.py, Http.py, ...);
	remove py2 'xrange' in progressbar.py docstrings; drop the widespread '== True' / '== False' comparisons.
