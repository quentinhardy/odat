#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from DirectoryManagement import DirectoryManagement
import logging,oracledb
#from OracleDatabase import OracleDatabase
from Utils import ErrorSQLRequest, checkOptionsGivenByTheUser
from Constants import *

class DbmsLob (DirectoryManagement):	
	'''
	Allow the user to read file thanks to DBMS_LOB
	'''
	def __init__(self,args):
		'''
		Constructor
		'''
		logging.debug("DbmsLob object created")
		DirectoryManagement.__init__(self,args)
		self.__setDirectoryName__()
		
	def getFile (self,remotePath, remoteNameFile, localFile):
		'''
		Copy the remoteNameFile file (stored in remotePath) to localFile, read binary-safe by loading the
		BFILE into a temporary BLOB with DBMS_LOB.LOADFROMFILE and reading it back in Python. No DBMS_OUTPUT
		(fixes BUG-05: the ORA-20000 / ORU-10027 buffer overflow and the binary corruption from routing
		bytes through UTL_RAW.CAST_TO_VARCHAR2 + dbms_output). Also actually writes localFile (the old code
		never did). Return the bytes, False if the file does not exist, b'' if empty, or an Exception.
		'''
		logging.info("Copy the {0} remote file (stored in {1}) to {2}".format(remoteNameFile, remotePath, localFile))
		isFileExist = self.getFileExist(remotePath, remoteNameFile)
		if isFileExist != True:
			return isFileExist  # False (not exist) or an Exception
		status = self.__createOrRemplaceDirectory__(remotePath)
		if isinstance(status, Exception): return status
		# Load the whole BFILE into a temp BLOB, then read it in Python. Binary-safe and free of the
		# DBMS_OUTPUT line/buffer limits that broke the old DBMS_LOB.READ + dbms_output approach.
		DBMS_LOB_GET_FILE = ("DECLARE src BFILE := BFILENAME(:dir, :fname); len INTEGER; "
			"BEGIN DBMS_LOB.OPEN(src, DBMS_LOB.LOB_READONLY); len := DBMS_LOB.GETLENGTH(src); "
			"IF len > 0 THEN DBMS_LOB.LOADFROMFILE(:blob, src, len); END IF; "
			"DBMS_LOB.CLOSE(src); "
			"EXCEPTION WHEN OTHERS THEN IF DBMS_LOB.ISOPEN(src) = 1 THEN DBMS_LOB.CLOSE(src); END IF; RAISE; END;")
		data = b""
		cursor = self.args['dbcon'].cursor()
		try:
			templob = self.args['dbcon'].createlob(oracledb.DB_TYPE_BLOB)
			if self.args['show_sql_requests'] == True:
				logging.debug("Executing: {0}".format(DBMS_LOB_GET_FILE))
			cursor.execute(DBMS_LOB_GET_FILE, {'dir': self.directoryName, 'fname': remoteNameFile, 'blob': templob})
			read = templob.read()
			data = read if read else b""
		except Exception as e:
			logging.info("Impossible to read the file with DBMS_LOB.LOADFROMFILE: {0}".format(self.cleanError(e)))
			cursor.close()
			self.__dropDirectory__()
			return ErrorSQLRequest(e)
		cursor.close()
		self.__dropDirectory__()
		self.writeFile(localFile, data, mode='wb')
		return data
	
	def getFileExist (self, remotePath, remoteNameFile):
		'''
		Return true if file exists
		'''
		exist, returnedValue = False, False
		logging.info("Test if the {1}{0} file exists".format(remoteNameFile,remotePath))
		self.__setDirectoryName__()
		status = self.__createOrRemplaceDirectory__(remotePath)
		if isinstance(status,Exception): return status
		DBMS_LOB_FILE_EXISTS = "DECLARE l_loc BFILE; l_ret BOOLEAN := FALSE; BEGIN l_loc := BFILENAME('{0}','{1}'); l_ret := DBMS_LOB.FILEEXISTS(l_loc) = 1; IF (l_ret) THEN dbms_output.put_line('True'); ELSE dbms_output.put_line('False'); END IF;END;"
		cursor = self.args['dbcon'].cursor()
		try :
			cursor.callproc("dbms_output.enable")
			try:
				cursor.execute(DBMS_LOB_FILE_EXISTS.format(self.directoryName, remoteNameFile))
			except Exception as e:
				logging.info("Impossible to execute the query `{0}`: {1}".format(DBMS_LOB_FILE_EXISTS, self.cleanError(e)))
				returnedValue = ErrorSQLRequest(e)
			else :
				statusVar = cursor.var(oracledb.NUMBER)
				lineVar = cursor.var(oracledb.STRING)
				cursor.callproc("dbms_output.get_line", (lineVar, statusVar))
				if statusVar.getvalue() != 0: returnedValue = False
				line = lineVar.getvalue()
				if line == None : 
					line = ''	
				if "True" in line : 
					logging.debug("The file exist: good news")
					returnedValue = True
				elif "False" in line :
					logging.debug("The file doesn't exist") 
					returnedValue = False
				else :
					logging.warning("Can't know if the file exist. There is an error: {0}".format(line)) 
					returnedValue = ErrorSQLRequest(line)
			cursor.close()
		except Exception as e: 
			returnedValue = ErrorSQLRequest(e)
		self.__dropDirectory__()
		return returnedValue
		
	def testAll(self):
		'''
		Test all functions
		'''
		folder = self.__generateRandomString__()	
		self.args['print'].subtitle("DBMS_LOB to read files ?")
		logging.info("Simulate the file reading in the {0} folder thanks to DBMS_LOB".format(folder))
		status = self.getFile (remotePath=folder, remoteNameFile='data.txt', localFile="test.txt")
		if status == True or status == False:
			self.args['print'].goodNews("OK")
		else : 
			self.args['print'].badNews("KO")
		
def runDbmsLob (args):
	'''
	Run the DbmsLob module
	'''
	status = True
	if checkOptionsGivenByTheUser(args,["test-module","getFile"]) == False : return EXIT_MISS_ARGUMENT
	dbmsLob = DbmsLob(args)
	status = dbmsLob.connection(stopIfError=True)
	if args['test-module'] == True :
		args['print'].title("Test if the DbmsLob module can be used")
		status = dbmsLob.testAll()
	#Option 1: getFile
	if args['getFile'] != None:
		args['print'].title("Read the {0} file stored in the {1} path".format(args['getFile'][1],args['getFile'][0]))
		data = dbmsLob.getFile (remotePath=args['getFile'][0], remoteNameFile=args['getFile'][1], localFile=args['getFile'][2])
		if isinstance(data,Exception):
			args['print'].badNews("There is an error: {0}".format(data))
		elif data == False : args['print'].badNews("The {0} file in {1} doesn't exist".format(args['getFile'][1],args['getFile'][0]))
		elif data == '' : args['print'].badNews("The {0} file is empty".format(args['getFile']))
		else :
			args['print'].goodNews("Data stored in the {0} file sored in {1} (copied in {2} locally):\n{3}".format(args['getFile'][1],args['getFile'][0],args['getFile'][2],data))
		

		
