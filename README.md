| __Quentin HARDY__                |
| -------------------------------- |
| __quentin.hardy@protonmail.com__ |
| __quentin.hardy@bt.com__         |

<p align="center">
  <img src="./pictures/ODAT_Logo.png" alt="ODAT" width="420">
</p>

Current Version : __6.1.0 (30/12/2026)__

__ODAT__ (Oracle Database Attacking Tool) is an open source __penetration testing__ tool that tests the security of __Oracle Databases remotely__.

Usage examples of ODAT:
* You have an Oracle database listening remotely and want to find valid __SIDs__, instance names and __credentials__ in order to connect to the database
* You have a valid Oracle account on a database and want to __escalate your privileges__ to become DBA or SYSDBA
* You have an Oracle account and you want to __execute system commands__ (e.g. __reverse shell__) in order to move forward on the operating system hosting the database

Tested on Oracle Database __10g__,  __11g__,  __12c__, __18c__, __19c__, __21c__ and __23ai__.

Notice it is __recommended__ to use the __development__ version  (*git clone*), *master-python3* branch (python 3 version). __ODAT linux standalone__ version (not up to date) at [https://github.com/quentinhardy/odat/releases/](https://github.com/quentinhardy/odat/releases/). 

Features
====

Thanks to ODAT, you can:

* search __valid SID__ on a remote Oracle Database listener via:
  * a dictionary attack
  * a brute force attack
  * ALIAS of the listener
* search __valid Service Name__ on a remote Oracle Database listener via:
  * a dictionary attack
  * a brute force attack
  * ALIAS of the listener
* search Oracle __accounts__ using:
  * a dictionary attack
  * each Oracle user like the password (an account is required before using this attack)
* __execute system commands__ on the database server using:
  * DBMS_SCHEDULER
  * JAVA
  * external tables
  * oradbg
* __download files__ stored on the database server using:
  * UTL_FILE
  * DBMS_XSLPROCESSOR
  * external tables
  * CTXSYS
  * DBMS_LOB
  * JAVA
  * DBMS_SCHEDULER
* __upload files__ on the database server using:
  * UTL_FILE
  * DBMS_XSLPROCESSOR
  * DBMS_ADVISOR
  * JAVA
  * DBMS_SCHEDULER
* __delete files__ using:
  * UTL_FILE
  * JAVA
* __explore the remote filesystem__ (no OS command) using JAVA:
  * list a directory, list filesystem roots/drives
  * show path metadata (type, size, dates, permissions)
  * create a directory
  * search files/directories by name
  * search a pattern inside file contents
  * show OS/user/Java properties of the server
* __gain privileged access__ using these following system privileges combinations (see help for *privesc* module commands):
  * CREATE ANY PROCEDURE
  * CREATE PROCEDURE and EXECUTE ANY PROCEDURE
  * CREATE ANY TRIGGER (and CREATE PROCEDURE)
  * ANALYZE ANY (and CREATE PROCEDURE)
  * CREATE ANY INDEX (and CREATE PROCEDURE)
* __send/receive HTTP requests__ from the database server using:
  * UTL_HTTP
  * HttpUriType
* __scan ports__ of the local server or a remote server using:
  * UTL_HTTP
  * HttpUriType
  * UTL_TCP
* __capture an SMB authentication__ through:
  * an index to trigger an SMB connection
* exploit some CVE: 
  * the [__CVE-2012-3137__](http://cvedetails.com/cve/2012-3137)
      * pickup the session key and salt for arbitrary users
      * attack by dictionary on sessions
  * the [__CVE-2012-????__](https://twitter.com/gokhanatil/status/595853921479991297): An authenticated user can modify any table they can select from, even without the normal ALTER privilege. 
  * the [__CVE-2012-1675__](http://seclists.org/fulldisclosure/2012/Apr/204) (aka TNS poisoning attack)
  * the [__CVE-2010-0867__](https://nvd.nist.gov/vuln/detail/CVE-2010-0867): a `CREATE SESSION`-only user escalates to DBA by running PL/SQL as SYS via `DBMS_JAVA.SET_OUTPUT_TO_JAVA` (Oracle 11g before the April 2010 CPU)
* __search in column names__ thanks to the *search* module:
  * search a pattern (ex: password) in column names
* __dump/extract table data__ thanks to the *search* module:
  * dump one or several tables/views (with SQL LIKE wildcards)
  * dump all accessible tables/views at once (system schemas excluded by default)
  * save the result into an XLSX file (one sheet per table)
* __steal password hashes__ of the database users using:
  * DBMS_METADATA.GET_DDL (DBA but not SYSDBA)
  * the CVE-2012-3137 session key and salt (see below)
* __unwrap__ PL/SQL source code (10g/11g and 12c)
* get __system privileges__ and __roles granted__. It is possible to get privileges and roles of roles granted also
* get __basic technical information__ about the database/instance thanks to the *search* module (`--basic-info`): version, Service Name, SID, databases, Oracle Database Vault status, Java status, hostname, IP address, password policy, current privileges and roles, installed patches, etc.
* execute arbitrary SELECT requests (aka minimal sql shell)
* __connect without the Oracle Instant Client__ using pure-Python __Thin mode__ (`--thin`, requires Oracle Database 12.1+)
* __spoof the client identity recorded in `V$SESSION`__ (to blend in / evade detection) using:
  * `--program`, `--machine`, `--osuser` (Thin mode only)
  * `--module` (Thick and Thin mode)
  * defaults can be set once in `conf/odat.conf`

This list is not exhaustive.

Mind map - ODAT & Oracle Database pentests
====

![Alt text](./pictures/odat_mind_map_v1.0.jpg)

Supported Platforms and dependencies
====

ODAT is compatible with __Linux__ only.

__Standalone version__ exists so you don't need to install dependencies (see [https://github.com/quentinhardy/odat/releases/](https://github.com/quentinhardy/odat/releases/)).
The ODAT standalone has been generated thanks to *pyinstaller*.

If you want to have the __development version__ installed on your computer, these following tools and dependencies are needed:
* Language: Python 3 (tested with Python 3.10 and 3.14)
* Oracle dependencies: 
  * Instant Oracle basic
  * Instant Oracle sdk
* Python libraries, see `requirements.txt`: 

Installation (for development version) - Recommended
====

This section explains how to install the Oracle Instant Client, _python-oracledb_ and the other Python libraries that the development version of ODAT needs on Ubuntu. The packages are installed directly into your chosen Python interpreter, not into a virtual environment.

* Clone the repository to get the ODAT source code:
```bash
git clone https://github.com/quentinhardy/odat.git
```

* Update wiki pages in this repository for getting the ODAT documentation locally:
```bash
cd odat/
git submodule init
git submodule update
```

* Important notice:
  * __Thick mode (Instant Client):__ if you need to reach old database servers or want a single standalone that connects to any version, pick the client from the _oldest_ target you must reach: the __11.2 Instant Client__ connects back to 9i (9.2), a __12.1__ client back to 10g R2 (10.2), while recent clients (12.2 / 18c / 19c / 21c / 23ai) only connect back to 11.2+. For modern targets, any recent Instant Client works.
  * __Thin mode (no Instant Client):__ alternatively, run ODAT with `--thin` for a pure-Python connection that needs no Instant Client at all (requires Oracle Database 12.1+). Handy for the standalone too, since nothing extra has to be bundled.

* Get instant client basic, sdk (devel) and sqlplus from the Oracle website:
  * X64: http://www.oracle.com/technetwork/topics/linuxx86-64soft-092277.html
  * X86: http://www.oracle.com/technetwork/topics/linuxsoft-082809.html

* Install *python3-dev*, *alien* and *libaio1* package (for sqlplus):
```bash
sudo apt-get install libaio1 python3-dev alien python3-pip
```

* Generate DEB files from RPM files with :
```bash
sudo alien --to-deb oracle-instantclient19.3-basic-???.x???.rpm
sudo alien --to-deb oracle-instantclient19.3-devel-???.x???.rpm
```

* Install instant client basic, sdk and sqlplus:
```bash
sudo dpkg -i oracle-instantclient19.3-basic-???.x???.deb
sudo dpkg -i oracle-instantclient19.3-devel_???_???.deb
```

* Put these lines in your */etc/profile* file in order to define Oracle *env* variables:
```bash
export ORACLE_HOME=/usr/lib/oracle/19.3/client64/
export LD_LIBRARY_PATH=$LD_LIBRARY_PATH:$ORACLE_HOME/lib
export PATH=${ORACLE_HOME}bin:$PATH
```

* Restart your session (to apply env variables)

* Create the */etc/ld.so.conf.d/oracle.conf* file and add the path to Oracle home:
```
/usr/lib/oracle/19.3/client64/lib/
```

* Update the ldpath using:
```bash
sudo ldconfig
```

* Install *python-oracledb*
```bash
pip3 install oracledb
```

* Test if all is good:
```bash
python3 -c 'import oracledb; oracledb.init_oracle_client(); print(oracledb.clientversion())'
```
> This command should *just return* without errors.

* Install the python libraries. The simplest way is to use the provided `requirements.txt`:
```bash
pip3 install -r requirements.txt
```

> **Important:** install the libraries into the *same* Python interpreter that runs `odat.py`.
> If you use a virtualenv, activate it and start ODAT with `python odat.py` (not `./odat.py`),
> because the `odat.py` shebang points at the system Python and would otherwise bypass the venv
> (this is the usual cause of `ModuleNotFoundError: No module named 'Crypto'`).

Or install them one by one (equivalent to the file above):
```bash
sudo apt-get install python3-scapy
sudo pip3 install oracledb pycryptodome passlib python-libnmap openpyxl colorlog termcolor
sudo pip3 install argcomplete && sudo activate-global-python-argcomplete
```
`scapy`, `colorlog`, `termcolor` and `argcomplete` are optional (ODAT runs without them and the related features degrade gracefully); `oracledb`, `pycryptodome`, `passlib`, `python-libnmap` and `openpyxl` are required.

* Download and install the __development__ version of pyinstaller (http://www.pyinstaller.org/) for python 3.
```bash
python setup.py install
```

* or install through pip:
```bash
pip3 install pyinstaller
```

* Run ODAT:
```bash
./odat.py -h
```

> __Good job if you have no errors:)__

Docs and examples
====

Docs and examples are on the [__WIKI__](https://github.com/quentinhardy/odat/wiki) 

Connecting to a database
====

A connection to a database is defined by four independent choices:

* __Driver mode__:
  * __Thick__ (default): uses the Oracle Instant Client libraries. Supports old and new database versions.
  * __Thin__ (`--thin`): pure Python, no Instant Client needed, but requires Oracle Database 12.1+.
* __Target identifier__:
  * `-d SID`: connect by System ID (the CDB instance).
  * `-n SERVICE_NAME`: connect by Service Name (usually a PDB in multitenant databases).
  * `-t`: build a full TNS connection string instead of `host:port/instance`.
* __Privilege level__: normal (default), `--sysdba`, or `--sysoper`.
* __Client identity recorded in `V$SESSION`__: `--client-driver`, and (Thin mode) `--program` / `--machine` / `--osuser`, plus `--module` (both modes). These can be set once in `conf/odat.conf`.

Examples:
```bash
# Thick (default), connect to a PDB by service name
python3 odat.py all -s 1.2.3.4 -p 1521 -n ORCLPDB1 -U system -P password

# As SYSDBA, by SID
python3 odat.py all -s 1.2.3.4 -p 1521 -d ORCLCDB -U sys -P password --sysdba

# Thin mode (no Instant Client) with a spoofed client identity
python3 odat.py all -s 1.2.3.4 -p 1521 -n ORCLPDB1 -U system -P password \
  --thin --program sqlplus --machine APPSRV01 --osuser oracle
```

Changelog
====
* Version __6.1.0__ (__30/12/2026__):
  * __python-oracledb Thin mode__ (`--thin`): connect in pure Python, without the Oracle Instant Client (requires Oracle Database 12.1+). __Thick mode__ stays the __default__.
  * __Session metadata spoofing__: new `--program`, `--machine`, `--osuser` (__Thin mode only__) and `--module` (Thick and Thin) to control the client identity recorded in `V$SESSION`. Thx to @mytv86446 for idea.
  * __`conf/odat.conf`__: optional default configuration file for the options above and for `thin` __only__ (precedence: command line > `odat.conf` > built-in default).
  * __Thin-mode error handling__: `sidguesser` / `snguesser` no longer report false positives on `DPY-6005` (closed port, unreachable host, unknown SID/service); actionable hints added for `DPY-3015` (password verifier unsupported in Thin mode) and `DPY-3010` (database too old for Thin).
  * __`stealremotepwds`__: added the missing `--client-driver` option (without it the module silently fell back to Thin mode).
  * __CVE-2012-3137__ (`stealremotepwds`): sniff on the network interface that actually reaches the target, fixing empty captures when the target is reached through a VM/VPN interface.
  * `--thin` regression tests added to `testAllOdatModules.sh`.
* Version __6.0.0__ (__09/12/2026__):
  * all source modules moved into `src/`, with a thin `odat.py` launcher kept in the root.
  * __Python 3 / modern stack__: 
      * runs on __python-oracledb__ (thick mode by default) instead of the unmaintained _cx_Oracle_
      * __pycryptodome__ instead of _pycrypto_
      * _Tnspoison_ rewritten with a threaded TCP proxy (the removed _asyncore_), so it works on Python 3.12+. 
      * Invalid escape sequences fixed with raw strings 
      * __Oracle 21c & 23ai__ recognized in version checks
      * Added __requirements.txt__ and switched the shebang to `#!/usr/bin/env python3` so an activated virtualenv is respected.
  * __Java module. A full set of OS command free file operations__ via `java.io` (work on Linux & Windows, tested 11.1→21c): 
    * __--ls__, __--cat__, __--download__ / __--upload__, 
    * __--rm__, __--mkdir__, __--stat__
    * __--find__ (recursive name search), __--grep__ (recursive content search, bounded, cancellable with Ctrl-C), 
    * __--drives__, __--info__, __--allow-fileio__ auto-grants the needed `FilePermission` on the target path for low-privilege users. 
    * `java --exec` output capture fixed on Windows, and its output limit raised from 4 000 to 32 767 bytes (CLOB instead of VARCHAR2).
  * __DbmsScheduler file transfer__: new commands __--get-file__ and __--put-file__ to download/upload a file as a binary-safe BLOB over the connection (no OS command)
  * __Search module, dump/show table data__: 
    * `--dump` now supports __SQL LIKE wildcards__ and resolves __views__ too
    * new __--dump-all__ (dump every accessible table, system schemas excluded by default, __--include-system__ to add them back, __--no-views__ to skip views)
    * __--max-rows__ cap (default 100) enforced DB-side with `ROWNUM` + `fetchmany` streaming
    * __--dump-file__ now writes streamed __XLSX only__ (one sheet per table), LOB/binary-aware cells capped to Excel's 32 767-char limit
    * `--desc-tables` can target specific tables, row counts printed per table `pwd-column-names`, and PL/SQL block + semicolon support in `sql-shell`.
  * __Credential theft__: new __--get-passwords-ddl__ to extract hashed user passwords via `DBMS_METADATA.GET_DDL` when the current user is DBA but not SYSDBA.
  * __New CVE exploit (privilege escalation)__: __cve --cve-2010-0867__ escalates a `CREATE SESSION`-only user to __DBA__ on Oracle 11g (before the April 2010 CPU) by running PL/SQL as SYS through `DBMS_JAVA.SET_OUTPUT_TO_JAVA` (triggered via `DBMS_CDC_ISUBSCRIBE`); `cve --test-module` detects it without granting any privilege.
  * __Binary-safe file reading__: `utlfile --getFile` and `dbmslob --getFile` fixed for long-line/binary files (read into a temp BLOB via `UTL_FILE.GET_RAW` / `DBMS_LOB.LOADFROMFILE` and read back in Python).
  * __Guessing improvements__: SID and Service Name guessing now based on Oracle error codes (Oracle 23-compatible), ALIASes tested as SIDs (split on `_`).
  * __Output & robustness__: 
    * new __--output-file__ to save ODAT output and logs to a file (no colors)
    * `getScreenSize()` no longer crashes when stdout is not a terminal
    * fixed a crash on `datetime` (and other non-string) cells
    * port-scan table width fix in `utlhttp`/`httpuritype`
    * `oradbg` reports "unsupported on this version" instead of a bare error on `ORA-02065`
    * `passwordguesser` fails cleanly on an unreadable credential file and no longer crashes on the "already tested" prompt when run without a TTY.
* Version __5.1.1__ (__27/04/2022__):
  * print a warning message when an "ORA-12519 - TNS:no appropriate service handler found" occured. This error can be triggered by the database server (listener) when too many connections have been established (when bruteforcing credentials for example). In this case, __--sleep__ option should be used (e.g. *--sleep 0.2*).
* Version __5.1__ (__12/03/2021__):
  * new option in _all_ module: __--nmap-file__ for loading all Oracle databases from a nmap XML output file
  * new option in _all_ module: __-l__ for loading all targets from a text file (ip:port or ip on each line) 
  * In _all_ module, a TCP connection is tested on each target before to start ODAT tests now. __--timeout-tcp-check__ can be used to manage timeout value.
  * In _all_ module, a test is done on each target now for checking if the TNS listener is well configured. This test is done after TCP connection test.
  * new global option: __--client-driver__. Allows to set the client name for database connection (__client_driver__ from __V$SESSION_CONNECT_INFO__). 
    Useful for applications whose end-users are not aware cx_Oracle is being used. By default, 'sql*plus' now.
  * ODAT accepts a __sqlnet.ora__ file now. A default file is in __conf/__. The timeout TCP & OUTBOUND (TNS) connection is set to 60 seconds by default now.  
* Version __5.0__ (__08/02/2021__):
  * Important new module: __Service Name Guesser__, for searching valid Service Names. Specific module named __*snguesser*__ and integrated in *all* module too. By default, *all* module searches all valid Service Names now after searching SIDs. SIDs can be identical to Service Name. When a Service Name is found but not a SID, Service Name can be used as a SID for connection.
  * __--basic-info__ option in _search_ module for getting some basic technical information about the database/instance. It gets Service Name, SID, databases, Oracle Database Vault status, Java status, hostname, IP address of the server, password policy, current system privileges, current roles, patches (when >= 12c and user is privileged), etc. Requires high privileges for very interesting information (e.g. password policy & lock status).
  * Reverse shell implemented in _DbmsScheduler_ module when the target is Windows. Starts a minimal http server, makes the Oracle Database download the powershell code and executes it remotely. The user has an interactive PS shell. Downloaded file is removed automatically.
  * _--make-download_ option implemented in _DbmsScheduler_ in order to make download a Windows target a script/binary file.
  * Bug fix in output in _DbmsScheduler_ module (_printOSCmdOutput()_).
  * Better explanations in _DbmsScheduler_ module (options).
* Version __4.3__ (__28/06/2020__):
  * new option: _--both-ul_. Try each password in lower case and upper case if it is not done in credential file(s)
  * new option: _--random-order_. Test accounts in random order. By default, it uses the text file order
  * all passwords are tested in lower case now by default (account files modified from upper to lower case)
  * some new accounts
* Version __4.2__ (__04/02/2020__):
  * minimal interactive SQL shell in search module
  * new feature for downloading files with DBMS_XSLPROCESSOR.read2clob in DbmsXslprocessor module
  * improvement for having remote OS after authentication
  * bug fix (e.g. terminal size)
* Version __4.1__ (__01/15/2020__):
  * Option for connection with SERVICE NAME instead of SID
  * Encoding set to UTF-8 by default for some operations (e.g. NVARCHAR2 and NCLOB, VARCHAR2 and CLOB)
  * Multiple bug fixes (encoding problems)
* Version __4.0__ (__08/10/2019__):
  * Odat with python 3, stable version
* Version __3.0__ (__01/09/2019__):
  * Compatible with Oracle Database 18c
  * New option in Java module for setting the path to shell (e.g. /usr/bin/sh when CentOS)
* Version __2.3.2__ (__16/07/2019__):
  * Bug fixes:
    * external table and false negative
* Version __2.3.1__ (__10/08/2018__):
  * New option in Java module for exploiting CVE-2018-3004: It allows an authenticated user to arbitrarily write to files on the OS (Privilege escalation with bypass built in Oracle JVM security). More details [http://obtruse.syfrtext.com/2018/07/oracle-privilege-escalation-via.html](http://obtruse.syfrtext.com/2018/07/oracle-privilege-escalation-via.html). 
* Version __2.3__ (__06/03/2018__):
  * Bug fixes:
    * Some database credentials could not be detected in passwordguesser module (when it tries to connect as SYSDBA/SYSOPER before). Important bug fix!
    * PPoutput missing in smb module (thx to dirkjanm)
    * False positive in tnspoison module
    * Sometimes, impossible to get version from VSNNUM
  * Improvements:
    * Performance improvements when you bruteforce accounts.
    * Option for connection with a TNS Connection String
    * New trivial credentials in accounts file
    * Better read file method in dbmsLob module (thx to omair2084)
* Version __2.2.1__ (__12/04/2017__):
  * Bug fixes: 
    * Version in tnscmd ([info](https://github.com/quentinhardy/odat/commit/9b7ec57cfed0fe74381edff28b73532562acaa2c))
    * External module (Catch an Oracle error)
    * Catch error when "connection to server failed"
    * Tnscmd: "The server SID must be given with the '-d SID' option
    * TypeError Bug Fix in tnspoison module
    * TNS poisoning module when port!=1521 (Integer bug) 
  * Improvements:
    * New SIDs
* Version __2.2__ (__25/03/2016__):
  * A new module (_tnspoison_) for exploiting the TNS listener poisoning attack (CVE-2012-1675). Big thanks to [Joxean Koret](http://seclists.org/fulldisclosure/2012/Apr/204) and [donctl](https://github.com/donctl).
  * Some bug fixes
  * Better help menu
  * [__WIKI__ pages](https://github.com/quentinhardy/odat/wiki) in the ODAT repository
* Version __2.1__ (__04/03/2016__) :
  * A new module (_cve_) for exploiting some CVE (Common Vulnerabilities and Exposures). CVE-2012-3137 (perhaps this number, I'm not sure...) implemented at the moment: An authenticated user can modify any table they can select from, even without the normal ALTER privilege.
  * new option (__--accounts-files__) for remote authentication attack which uses 2 distinct files: a login list and password list.
  * Print 10g passwords for oclHashcat compatibility.
  * bug fixes (listening with __nc__).
* Version __2.0__ (__21/02/2016__) :
  * A new module (_privesc_) for using system privileges of an Oracle user (e.g. CREATE ANY PROCEDURE) in order to gain privileged access (i.e. DBA). System privileges that can be used by ODAT in this version:
    * CREATE ANY PROCEDURE: execution of arbitrary requests with APEX_040200's privileges (e.g. modification of Oracle users' passwords)
    * CREATE PROCEDURE and EXECUTE ANY PROCEDURE: execution of arbitrary requests as SYS (e.g. gives DBA role to a user)
    * CREATE ANY TRIGGER (and CREATE PROCEDURE): execution of arbitrary requests as SYS (e.g. gives DBA role to a user)
    * ANALYZE ANY (and CREATE PROCEDURE): execution of arbitrary requests as SYS (e.g. gives DBA role to a user)
    * CREATE ANY INDEX (and CREATE PROCEDURE): execution of arbitrary requests as SYS (e.g. gives DBA role to a user)
  * The module _privesc_ can be used to get all system privileges and roles granted. It shows system privileges that can be used to gain privileged access.
  * new option (-vvv) for showing SQL requests sent by ODAT in debugs
  * standalone version moved to *releases* ([https://github.com/quentinhardy/odat/releases/](https://github.com/quentinhardy/odat/releases/))
* Version __1.6__ (__14/07/2015__) :
  * new feature to detect if a target is vulnerable to TNS poisoning (CVE-2012-1675)
  * new module named *unwrapper* to unwrap PL/SQL source code wrapped, from a file or a remote database
  * some improvements done
* Version __1.5__ (__17/03/2015__) :
  * new module named *search* in order to search in column names
  * some improvements done (ex: output of tables)
  * new option : output encoding
* Version __1.4__ (__07/12/2014__) :
  * fix some false positives
  * improve the CVE-2012-3137 module: check more easily if the vulnerability can be exploited
* Version __1.3__ (__07/10/2014__) : 
  * add the *-C* option in the *all* module. This module can be used to use file which contains credentials (disable the *-U* and *-P* option)
  * add the *tnscmd* module to get TNS *alias*, database *version* (thanks to VSNNUM) and TNS *status*
  * bug fix: name server can be given to the *-s* option
* Version __1.2__ (__08/08/2014__) : 
  * add the *SMB* module to capture an SMB authentication
  * add an option (*SHOW_SQL_REQUESTS_IN_VERBOSE_MODE*) in *Constants.py* to show SQL requests sent to the database server
* Version __1.1__ (__28/07/2014__) : 
  * add the *DBMS_LOB* module useful in order to download files stored on a remote server through Oracle Database.
  * bug fix: java source code: "getenv no longer supported, use properties and -D instead"
* Version __1.0__ (__26/06/2014__) : 
  * first ODAT version.

Donation
====
If you want to support my work doing a donation, I will appreciate a lot:

* Via BTC: 36FugL6SnFrFfbVXRPcJATK9GsXEY6mJbf
