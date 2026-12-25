# SPDX-License-Identifier: BUSL-1.1
"""Actual source fixtures retain the production exec boundary and narrow test exception."""
import pathlib,tempfile,unittest
from check_architecture import architecture_errors,TENANT_TABLES

CLIENT_FIXTURES = (
 'go_module_export_collect_integration_test.go',
 'conda_proxy_integration_test.go',
 'conda_proxy_crash_integration_test.go',
 'staging_reclaim_process_integration_test.go',
 'conda_lifecycle_integration_test.go',
 'hosted_lifecycle_integration_test.go',
)

class ArchitectureBoundary(unittest.TestCase):
 def setUp(self):
  self.temporary=tempfile.TemporaryDirectory(prefix='cratectl-architecture-')
  self.addCleanup(self.temporary.cleanup);self.root=pathlib.Path(self.temporary.name)
  self.write('internal/store/store.go','// SPDX-License-Identifier: BUSL-1.1\n'+','.join('"'+name+'"'for name in TENANT_TABLES))
 def write(self,name,text):
  p=self.root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(text)
 def test_a_parser_needs_a_fuzz_target(self):
  self.write('internal/words/words.go','// SPDX-License-Identifier: BUSL-1.1\npackage words\nfunc ParseIndex(raw []byte) error { return nil }\n')
  self.assertEqual(architecture_errors(self.root),['internal/words: parses input without a fuzz target'])
  self.write('internal/words/words_test.go','// SPDX-License-Identifier: BUSL-1.1\npackage words\nimport "testing"\nfunc FuzzIndex(f *testing.F) {}\n')
  self.assertEqual(architecture_errors(self.root),[])
 def test_json_is_written_in_a_fixed_order(self):
  body='// SPDX-License-Identifier: BUSL-1.1\npackage words\nimport %s\nfunc Write(m map[string]int) { %s }\n'
  for imported,call,allowed in (('"encoding/json/v2"','json.Marshal(m)',False),('"encoding/json/v2"','json.Marshal(m, json.Deterministic(true))',True),
                                ('"encoding/json/v2"','json.MarshalWrite(w, f(m)) // Deterministic(true)',False),('words "encoding/json/v2"','words.Marshal(m)',False),('"encoding/json"','json.Marshal(m)',True)):
   with self.subTest(call=call,imported=imported):
    self.write('internal/words/words.go',body%(imported,call))
    self.assertEqual(architecture_errors(self.root),[] if allowed else ['internal/words/words.go: JSON written without a fixed order; use Deterministic(true)'])
 def test_a_table_that_can_scroll_is_reached_with_the_keyboard(self):
  for tag,allowed in (('<div className="table-wrap">',False),('<div className="table-wrap"role="region"aria-label="Words">',False),('<div className="table-wrap"tabIndex={0}role="region"aria-label={more?"Words":"Word"}>',True)):
   with self.subTest(tag=tag):
    self.write('web/src/words.tsx','export const Words=()=>'+tag+'<table/></div>;')
    self.assertEqual(architecture_errors(self.root),[] if allowed else ['web/src/words.tsx: a table that can scroll needs role="region", a label and tabIndex={0}'])
 def test_a_state_updater_does_not_read_the_event(self):
  for handler,allowed in (('e=>setWords(current=>({...current,word:e.target.value}))',False),('e=>updateDraft(current=>{const next=f(current);return {...next,word:e.currentTarget.value}})',False),
                          ('e=>setWords((current)=>e.target.checked?[...current,id]:current.filter(item=>item!==id))',False),('e=>updateDraft(first(e),(current,value)=>({...current,word:e.target.value}))',False),
                          ('e=>updateDraft(e.target.value,(current,value)=>({...current,word:value}))',True),('e=>{const word=e.target.value;setWords(current=>({...current,word}))}',True),('e=>setWord(e.target.value)',True),('e=>setWords({...words,word:e.target.value})',True)):
   with self.subTest(handler=handler):
    self.write('web/src/words.tsx','export const Words=()=>\n <input onChange={'+handler+'}/>;')
    self.assertEqual(architecture_errors(self.root),[] if allowed else ['web/src/words.tsx:2: a state updater reads the event; read the value first, because React may have put the former one back'])
 def test_every_module_and_lock_file_is_scanned(self):
  self.write('go.mod','module words\n');self.write('integrations/words/LICENSE','MPL-2.0');self.write('integrations/words/go.mod','module more\n');self.write('web/package-lock.json','{}')
  self.write('web/node_modules/other/package-lock.json','{}')
  self.write('.github/dependabot.yml','updates:\n  - package-ecosystem: gomod\n    directory: /\n  - package-ecosystem: npm\n    directory: /web\n')
  self.write('.github/workflows/ci.yml','for module in .; do\nfor directory in web; do\n')
  self.assertEqual(architecture_errors(self.root),['integrations/words/go.mod: not scanned for known vulnerabilities in ci.yml','integrations/words/go.mod: not followed by Dependabot'])
  self.write('.github/workflows/ci.yml','for module in . integrations/words; do\nfor directory in web; do\n')
  self.write('.github/dependabot.yml','updates:\n  - package-ecosystem: gomod\n    directory: /\n  - package-ecosystem: gomod\n    directory: /integrations/words\n  - package-ecosystem: npm\n    directory: /web\n')
  self.assertEqual(architecture_errors(self.root),[])
 def test_owned_integration_fixture_is_excluded_from_product_and_keeps_crypto_boundary(self):
  for name in CLIENT_FIXTURES:
   p = "internal/server/" + name
   with self.subTest(path=p):
    self.write(p,'//go:build integration\n\n// SPDX-License-Identifier: BUSL-1.1\npackage server\nimport "os/exec"\n')
    self.assertEqual(architecture_errors(self.root),[])
    self.write(p,'//go:build integration\n\n// SPDX-License-Identifier: BUSL-1.1\npackage server\nimport "crypto/sha256"\n')
    self.assertTrue(any('crypto outside boundary'in e for e in architecture_errors(self.root)))
    (self.root/p).unlink()
 def test_test_filename_or_tags_cannot_broaden_the_production_execution_exception(self):
  invalid = [('server.go','//go:build integration'),('other_integration_test.go','//go:build integration')]
  invalid.extend((name,tag) for name in CLIENT_FIXTURES for tag in ('','//go:build integration || production'))
  for name,tag in invalid:
   with self.subTest(name=name,tag=tag):
    p=self.root/'internal/server';p.mkdir(exist_ok=True)
    for old in p.glob('*.go'):old.unlink()
    self.write('internal/server/'+name,tag+'\n\n// SPDX-License-Identifier: BUSL-1.1\npackage server\nimport "os/exec"\n')
    self.assertTrue(any('registry HTTP process may not invoke'in e for e in architecture_errors(self.root)))
 def test_a_choice_of_tags_still_needs_integration(self):
  body='\n\n// SPDX-License-Identifier: BUSL-1.1\npackage server\nimport "os/exec"\n'
  name='internal/server/console_template_integration_test.go'
  for tag,allowed in (('integration && (vsce || jf_agent)',True),('integration && vsce',True),('integration || (vsce || jf_agent)',False),
                      ('(integration && vsce) || jf_agent',False),('integration && (vsce || !jf_agent)',False),('vsce && (integration || jf_agent)',False)):
   with self.subTest(tag=tag):
    self.write(name,'//go:build '+tag+body)
    self.assertEqual(architecture_errors(self.root)==[],allowed)
 def test_core_ee_and_required_rls_checks_still_reject_real_source_fixtures(self):
  self.write('cmd/cratectl/main.go','package main\nimport "ctlplne.dev/cratectl/ee/authority"\n')
  self.write('internal/store/store.go','// SPDX-License-Identifier: BUSL-1.1\npackage store\n')
  errors=architecture_errors(self.root)
  self.assertTrue(any('core imports ee'in e for e in errors))
  self.assertTrue(any('missing license'in e for e in errors))
  self.assertTrue(any('missing forced RLS'in e for e in errors))
 def test_integrations_keep_the_mpl_client_model(self):
  self.write('integrations/sdk/client.go','// SPDX-License-Identifier: MPL-2.0\npackage sdk\n')
  self.assertTrue(any('missing the MPL-2.0 LICENSE'in e for e in architecture_errors(self.root)))
  self.write('integrations/sdk/LICENSE','Mozilla Public License Version 2.0\n')
  self.assertEqual(architecture_errors(self.root),[])
  self.write('integrations/sdk/extra.go','// SPDX-License-Identifier: BUSL-1.1\npackage sdk\n')
  self.assertTrue(any('must carry MPL-2.0'in e for e in architecture_errors(self.root)))

 def test_client_sdks_keep_the_mpl_client_model_and_stand_alone(self):
  self.write('pkg/client/client.go','// SPDX-License-Identifier: MPL-2.0\npackage client\n')
  self.assertTrue(any('missing the MPL-2.0 LICENSE'in e for e in architecture_errors(self.root)))
  self.write('pkg/client/LICENSE','Mozilla Public License Version 2.0\n')
  self.assertEqual(architecture_errors(self.root),[])
  self.write('pkg/client/core.go','// SPDX-License-Identifier: MPL-2.0\npackage client\nimport "ctlplne.dev/cratectl/internal/store"\n')
  self.assertTrue(any('client SDK code imports core'in e for e in architecture_errors(self.root)))
  self.write('pkg/client/core.go','// SPDX-License-Identifier: BUSL-1.1\npackage client\n')
  self.assertTrue(any('must carry MPL-2.0'in e for e in architecture_errors(self.root)))

if __name__=='__main__':unittest.main()
