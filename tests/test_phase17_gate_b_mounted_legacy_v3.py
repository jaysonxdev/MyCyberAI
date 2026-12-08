"""Versioned adapter fixture for unchanged legacy suites; preserves every result.

The archived master deliberately has no Phase 17 hook yet. Mount the supported
adapter on its disposable app, never copy the obsolete candidate API onto master.
"""
import unittest
from mycyberai.api import app
from mycyberai.unified_agents.adapter import attach_phase17_components
from mycyberai.continuous_learning import routes as learning_routes

class MountedLegacySuite(unittest.TestSuite):
 def run(self,result,debug=False):
  original=list(app.router.routes);schema=app.openapi_schema;engine=learning_routes._engine
  try:
   if any(path.startswith(('/api/agents','/api/learning-engine')) for path in app.openapi()['paths']):
    raise AssertionError('This versioned fixture requires the pinned unmodified master app')
   attach_phase17_components(app)
   return super().run(result,debug)
  finally:
   app.router.routes[:]=original;app.openapi_schema=schema;learning_routes._engine=engine

def load_tests(loader,tests,pattern):
 return MountedLegacySuite(loader.loadTestsFromNames(['test_unified_agents','test_continuous_learning']))
