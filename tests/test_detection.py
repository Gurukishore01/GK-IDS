import unittest,tempfile
from pathlib import Path
from app import app,init,attempt,db
class Detection(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(); app.config['DATABASE']=str(Path(self.tmp.name)/'test.sqlite'); init()
 def tearDown(self): self.tmp.cleanup()
 def test_lock_and_recovery(self):
  for i in range(5): self.assertEqual(attempt('demo','wrong','127.0.0.1',now=1000+i),'FAILED')
  self.assertEqual(attempt('demo','GK-demo-2026','127.0.0.1',now=1005),'LOCKED')
  self.assertEqual(attempt('demo','GK-demo-2026','127.0.0.1',now=1305),'SUCCESS')
  with db() as c: self.assertEqual(c.execute('SELECT count(*) FROM alerts').fetchone()[0],1)
 def test_window(self):
  for i in range(5): attempt('demo','wrong','127.0.0.1',now=1000+i*61)
  with db() as c: self.assertEqual(c.execute('SELECT count(*) FROM alerts').fetchone()[0],0)
 def test_pages(self):
  with app.test_client() as c:
   for p in ['/','/login','/logs','/alerts','/lab','/export']: self.assertEqual(c.get(p).status_code,200)
