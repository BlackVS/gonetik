"""Public release boundary tests; no credentials or remote writes."""
import argparse
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

spec = importlib.util.spec_from_file_location('release', Path(__file__).with_name('release.py'))
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)


class PublicReleaseTests(unittest.TestCase):
    def fixture(self, root):
        work = root / 'bundle'
        work.mkdir()
        artifacts = []
        for system, name in [('linux', 'gonetik-linux-amd64'), ('windows', 'gonetik-windows-amd64.exe')]:
            p = work / name
            p.write_bytes(('synthetic ' + name).encode())
            artifacts.append(dict(name=name, os=system, arch='amd64', bytes=p.stat().st_size, sha256=r.sha(p)))
        identity = dict(edition='community', version='v1.0.0', commit='a'*40, source_tree='b'*40)
        manifest = dict(identity, schema=2, product='gonetik', artifacts=artifacts)
        (work / 'gonetik-release.json').write_text(json.dumps(manifest))
        (work / 'THIRD_PARTY_NOTICES.txt').write_text('Synthetic notices')
        (work / 'release-notes.txt').write_text('Synthetic notes')
        (root / 'build.json').write_text(json.dumps(dict(identity=identity, manifest_sha256=r.sha(work / 'gonetik-release.json'))))
        return manifest

    def test_tampered_and_wrong_identity_bundles_are_not_signed(self):
        for case in ('changed', 'path', 'edition', 'version', 'tree', 'extra'):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                manifest = self.fixture(root)
                if case == 'changed': (root / 'bundle/gonetik-linux-amd64').write_bytes(b'changed')
                elif case == 'path': manifest['artifacts'][0]['name'] = '../outside'
                elif case == 'edition': manifest['edition'] = 'pro'
                elif case == 'version': manifest['version'] = 'v2.0.0'
                elif case == 'tree': manifest['source_tree'] = 'c'*40
                elif case == 'extra': (root / 'bundle/unexpected').write_text('extra')
                (root / 'bundle/gonetik-release.json').write_text(json.dumps(manifest))
                args = argparse.Namespace(output=root, version='v1.0.0', revision='a'*40)
                with patch.object(r, 'git', return_value='b'*40), patch.object(r, 'run', side_effect=AssertionError('must not sign')):
                    with self.assertRaises(ValueError): r.seal(args)

    def test_packaging_contract_and_signer_boundary(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.fixture(root)
            args = argparse.Namespace(output=root,version='v1.0.0',revision='a'*40,signer=Path('/trusted/signer'),public_key=Path('/trusted/public'),key_env='SYNTHETIC_KEY')
            def sign(command):
                self.assertEqual(command[0], args.signer)
                self.assertNotIn(str(root / 'bundle/gonetik-linux-amd64'), list(map(str,command)))
                (root / 'bundle/gonetik-release.json.sig').write_text('synthetic signature')
                return ''
            with patch.object(r,'git',return_value='b'*40), patch.object(r,'run',side_effect=sign):
                r.seal(args)
            files={p.name for p in (root/'publish').iterdir()}
            self.assertEqual(len(files),8)
            self.assertNotIn('build.json',files)
            for system,name in [('linux','gonetik-linux-amd64'),('windows','gonetik-windows-amd64.exe')]:
                with zipfile.ZipFile(root/'publish'/('gonetik-v1.0.0-community-'+system+'-amd64-offline.zip')) as archive:
                    self.assertEqual(set(archive.namelist()),{'gonetik-release.json','gonetik-release.json.sig','THIRD_PARTY_NOTICES.txt',name})

    def test_invalid_build_version_refuses_before_any_work(self):
        with self.assertRaises(ValueError):
            r.build(argparse.Namespace(version='v1.0.0;echo bad'))

    def test_publish_checks_hosted_bytes_before_promoting(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp); self.fixture(root)
            manifest=json.loads((root/'bundle/gonetik-release.json').read_text())
            (root/'bundle/gonetik-release.json.sig').write_text('synthetic signature')
            r.package(root,manifest)
            calls=[]
            def run(command):
                calls.append(list(map(str,command)))
                if command[0]=='git': return 'a'*40+'\trefs/tags/v1.0.0'
                if command[2]=='download':
                    (Path(command[-1])/'wrong').write_text('wrong')
                return ''
            args=argparse.Namespace(output=root,version='v1.0.0',revision='a'*40,repository='fixture/repo')
            with patch.object(r,'run',side_effect=run):
                with self.assertRaisesRegex(ValueError,'hosted assets'): r.publish(args)
            self.assertFalse(any('edit' in c for c in calls))


if __name__ == '__main__':
    unittest.main()
