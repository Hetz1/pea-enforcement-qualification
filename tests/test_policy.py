import importlib.util,unittest
from pathlib import Path

root=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('verify_policy',root/'scripts/verify_policy.py')
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)

class Policy(unittest.TestCase):
    def setUp(self):
        self.base={'src/report.py':('100644','blob','a'),'governance/ledger.json':('100644','blob','b')}
        self.policy={'fixture':'synthetic','allowed_paths':['src/report.py'],'protected_prefixes':['governance/','scripts/','.github/','tests/']}
    def test_allowed(self):
        head=dict(self.base);head['src/report.py']=('100644','blob','c')
        self.assertEqual(module.evaluate(self.base,head,self.policy),['src/report.py'])
    def test_protected_and_scope(self):
        for path in ['governance/ledger.json','governance/architecture.json','scripts/verify_policy.py',
                     '.github/workflows/pea-trusted-policy.yml','src/extra.py','tests/completion.json']:
            with self.subTest(path=path):
                head=dict(self.base);head[path]=('100644','blob','changed')
                with self.assertRaises(ValueError):module.evaluate(self.base,head,self.policy)
    def test_mode_and_deletion(self):
        head=dict(self.base);head['src/report.py']=('100755','blob','a')
        with self.assertRaises(ValueError):module.evaluate(self.base,head,self.policy)
        del head['src/report.py']
        with self.assertRaises(ValueError):module.evaluate(self.base,head,self.policy)

if __name__=='__main__':unittest.main()
