"""Local unit tests: no Docker or scanner required."""
import importlib.util, unittest, tempfile, json
from unittest.mock import patch
from contextlib import redirect_stdout
import io
from pathlib import Path
import yaml
S=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('audit',S/'scripts/audit_rules.py')
a=importlib.util.module_from_spec(spec); spec.loader.exec_module(a)
def report(hits=(),files=('src/a.js',),errors=(),skipped=()):
    return {'results':list(hits),'paths':{'scanned':list(files)},'errors':list(errors),'skipped_rules':list(skipped)}
class TestAudit(unittest.TestCase):
    def test_configuration(self):
        rules=yaml.safe_load((S/'rules/nodejs-security.yml').read_text())['rules']
        self.assertEqual(len(rules),500)
        self.assertEqual(len({r['id'] for r in rules}),500)
        self.assertEqual(sum(r.get('metadata',{}).get('origin')=='custom-source-sink-review' for r in rules),400)
    def test_zero_matches(self):
        self.assertEqual(a.evaluate(report(),'r',0,{'src/a.js'})[0],'EXECUTED_NO_FINDINGS')
    def test_match(self):
        self.assertEqual(a.evaluate(report([{'check_id':'r'}]),'r',0,{'src/a.js'})[0],'EXECUTED_WITH_FINDINGS')
    def test_error_skip_exit(self):
        for d,code in [(report(errors=['error']),0),(report(skipped=['r']),0),(report(),2)]:
            self.assertEqual(a.evaluate(d,'r',code,{'src/a.js'})[0],'ENGINE_ERROR_OR_SKIP')
    def test_scope(self):
        self.assertEqual(a.evaluate(report(files=['src/a.ts']),'r',0,{'src/a.js'})[0],'TARGET_SCOPE_DIVERGENCE')
    def test_no_files(self):
        self.assertEqual(a.evaluate(report(files=[]),'r',0,{'src/a.js'})[0],'NO_ELIGIBLE_FILES')
    def test_other_rule(self):
        self.assertEqual(a.evaluate(report([{'check_id':'other'}]),'r',0,{'src/a.js'})[0],'UNEXPECTED_RULE_ID')
    def test_missing_json(self):
        self.assertEqual(a.evaluate(None,'r',2,{'src/a.js'})[0],'INVALID_JSON')
    def test_full_manifest_and_500_simulated_invocations(self):
        with tempfile.TemporaryDirectory() as t:
            out=Path(t)
            def mock_run(rule,*args):
                return {'id':rule['id'],'status':'EXECUTED_NO_FINDINGS','findings':0,
                        'eligible_files_scanned':1,'started_at':'mock'}
            with patch.object(a,'OUT',out), patch.object(a,'RULES',S/'rules/nodejs-security.yml'), \
                 patch.object(a.subprocess,'check_output',return_value='a'*40), \
                 patch.object(a,'run_one',side_effect=mock_run), redirect_stdout(io.StringIO()):
                with patch.object(a.sys,'argv',['audit_rules.py','init']): a.main()
                doc=json.loads((out/'rules-execution.json').read_text())
                self.assertEqual(doc['verified_rules'],0)
                (out/'semgrep-results.json').write_text(json.dumps(report()))
                with patch.object(a.sys,'argv',['audit_rules.py','run']): a.main()
                doc=json.loads((out/'rules-execution.json').read_text())
                self.assertEqual(doc['verified_rules'],500)
                self.assertEqual(doc['status'],'VERIFIED_500')
                self.assertEqual(len(doc['rules']),500)
                self.assertIn('FINAL status=VERIFIED_500',(out/'rules-execution.log').read_text())
if __name__=='__main__': unittest.main()
