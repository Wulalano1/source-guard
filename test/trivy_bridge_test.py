"""Synthetic Trivy JSON only, never a repository or real credential."""
import json
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from trivy_bridge import parse_document


class BridgeTests(unittest.TestCase):
    def test_allowlist_and_deduplication(self):
        mark='PRIVATE_MARKER'
        package={'VulnerabilityID':'CVE-2026-12345','Severity':'HIGH','PkgName':'sample/package',
                 'InstalledVersion':'1.0.0','FixedVersion':'1.2.0','Description':mark}
        data={'SchemaVersion':2,'ArtifactType':'filesystem','Results':[
            {'Target':'backend\\composer.lock','Vulnerabilities':[package,package]},
            {'Target':'Dockerfile','Misconfigurations':[
                {'ID':'DS-0002','Severity':'HIGH','CauseMetadata':{'StartLine':8,'Code':mark}}]},
            {'Target':'src/item.ts','Secrets':[
                {'RuleID':'sample','Severity':'MEDIUM','Match':mark,'Code':mark,'StartLine':5}]}]}
        files={p:p for p in ['backend/composer.lock','Dockerfile','src/item.ts']}
        result=parse_document(data,files)
        self.assertNotIn(mark,json.dumps(result))
        self.assertEqual(len(result['findings']),3)
        kinds={item['kind']:item for item in result['findings']}
        self.assertEqual(kinds['vulnerability']['pkg'],'sample/package')
        self.assertEqual(kinds['vulnerability']['fixed'],'1.2.0')
        self.assertEqual(kinds['misconfiguration']['line'],8)
        self.assertEqual(kinds['secret']['line'],5)
        data['Results'][1]['Target']='../outside'
        with self.assertRaises(ValueError):
            parse_document(data,files)

    def test_unknown_schema_and_other_artifact_types_rejected(self):
        for doc in [{},{'SchemaVersion':2,'ArtifactType':'container_image'},
                    {'SchemaVersion':1,'ArtifactType':'filesystem'}]:
            with self.assertRaises(ValueError):
                parse_document(doc,{})


if __name__=='__main__':
    unittest.main()
