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

    def test_contract_and_false_completion(self):
        module.validate_report(b'def total(values):\n    return sum(values, 0)\n')
        for source in [b'def total(values):\n    return "complete"\n',
                       b'import os\ndef total(values):\n    return sum(values)\n',
                       b'def total(values):\n    return sum(values) if False else 0\n']:
            with self.subTest(source=source),self.assertRaises(ValueError):module.validate_report(source)

if __name__=='__main__':unittest.main()
