"""Observe native unittest results; execute the unchanged strict guard with explicit modules."""
import json,runpy,sys,unittest
from pathlib import Path

def identity(test):
 value=getattr(test,'id',None)
 return value() if callable(value) else unittest.TestCase.id(test)

class ObservedResult(unittest.TextTestResult):
 def __init__(self,*args,**kwargs):super().__init__(*args,**kwargs);self.success_ids=[]
 def addSuccess(self,test):self.success_ids.append(identity(test));super().addSuccess(test)

def describe(result):
 return {'run':result.testsRun,'success_ids':getattr(result,'success_ids',[]),'failures':[identity(test) for test,_ in result.failures],'errors':[identity(test) for test,_ in result.errors],'skips':[{'id':identity(test),'reason':reason} for test,reason in result.skipped],'expected_failures':[identity(test) for test,_ in result.expectedFailures],'unexpected_successes':[identity(test) for test in result.unexpectedSuccesses],'was_successful':result.wasSuccessful()}

def main():
 original=unittest.TextTestRunner.run
 def record(self,suite):
  result=original(self,suite)
  print('GATE_B_NATIVE_RESULT='+json.dumps(describe(result)))
  return result
 unittest.TextTestRunner.resultclass=ObservedResult
 unittest.TextTestRunner.run=record
 guard=Path.cwd()/'tools/offline_guard/run_offline_strict.py'
 sys.argv=[str(guard),*sys.argv[1:]]
 runpy.run_path(str(guard),run_name='__main__')
if __name__=='__main__':main()
