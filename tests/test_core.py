import unittest,tempfile,json
from pathlib import Path
from guardian import scan
class Test(unittest.TestCase):
 def test_redaction(self):
  with tempfile.TemporaryDirectory() as d:
   token='ghp_'+'a'*36; Path(d,'.env').write_text('ACCESS_TOKEN='+token)
   hits=scan(d); self.assertTrue(hits); self.assertNotIn(token,json.dumps(hits))
 def test_placeholders(self):
  with tempfile.TemporaryDirectory() as d:
   Path(d,'.env.example').write_text('API_KEY=your_api_key'); self.assertEqual(scan(d),[])
 def test_skip(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d,'node_modules'); p.mkdir(); (p/'x').write_text('ghp_'+'a'*36); self.assertEqual(scan(d),[])
 def test_private_key(self):
  with tempfile.TemporaryDirectory() as d:
   Path(d,'x').write_text('-----BEGIN PRIVATE KEY-----'); self.assertEqual(scan(d)[0]['rule'],'private-key')
 def test_exact_name(self):
  with tempfile.TemporaryDirectory() as d:
   Path(d,'.env').write_text('API_KEY=synthetic_value_123'); self.assertEqual(scan(d)[0]['rule'],'sensitive-assignment')
