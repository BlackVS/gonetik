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

    def publication(self, root):
        manifest = self.fixture(root)
        (root / 'bundle/gonetik-release.json.sig').write_text('synthetic signature')
        r.package(root, manifest)
        return argparse.Namespace(output=root, version='v1.0.0', revision='a'*40,
                                  repository='fixture/repo')

    def test_publish_rejects_bad_inputs_before_draft(self):
        for case, error in [('missing tag', 'public tag differs'),
                            ('wrong tag', 'public tag differs'),
                            ('edition', 'invalid publication version'),
                            ('version', 'invalid publication version'),
                            ('changed bytes', 'sealed assets changed')]:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                args = self.publication(root)
                ref = args.revision + '\trefs/tags/' + args.version
                if case == 'missing tag':
                    ref = ''
                elif case == 'wrong tag':
                    ref = 'c'*40 + '\trefs/tags/' + args.version
                elif case == 'changed bytes':
                    asset = root / 'publish/gonetik-community-linux-amd64'
                    asset.write_bytes(b'X' + asset.read_bytes()[1:])
                else:
                    path = root / 'sealed.json'
                    sealed = json.loads(path.read_text())
                    sealed[case] = 'pro' if case == 'edition' else 'v2.0.0'
                    path.write_text(json.dumps(sealed))

                with patch.object(r, 'run', return_value=ref) as run:
                    with self.assertRaisesRegex(ValueError, error):
                        r.publish(args)
                for call in run.call_args_list:
                    self.assertEqual(call.args[0][:2], ['git', 'ls-remote'])

    def test_publish_verifies_draft_and_public_release_in_order(self):
        for case in ('success', 'wrong files', 'hosted mismatch', 'still draft', 'different tag'):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                args = self.publication(root)
                result = dict(isDraft=case == 'still draft',
                              tagName='v2.0.0' if case == 'different tag' else args.version)
                steps = []
                uploaded = {}

                def run(command):
                    if command[0] == 'git':
                        self.assertEqual(command, ['git', 'ls-remote',
                                         'https://github.com/fixture/repo.git', 'refs/tags/v1.0.0'])
                        steps.append('tag')
                        return args.revision + '\trefs/tags/' + args.version
                    self.assertEqual(command[:2], ['gh', 'release'])
                    self.assertEqual(command[3], args.version)
                    self.assertEqual(command[command.index('--repo') + 1], args.repository)
                    action = command[2]
                    steps.append(action)
                    if action == 'create':
                        self.assertIn('--draft', command)
                        self.assertIn('--verify-tag', command)
                        for path in command[4:command.index('--repo')]:
                            uploaded[path.name] = path.read_bytes()
                    elif action == 'download':
                        dest = Path(command[command.index('--dir') + 1])
                        for name, data in uploaded.items():
                            (dest / name).write_bytes(data)
                        if case == 'wrong files':
                            (dest / 'unexpected').write_bytes(b'extra')
                        elif case == 'hosted mismatch':
                            asset = dest / 'gonetik-community-release.json'
                            asset.write_bytes(b'X' + asset.read_bytes()[1:])
                    elif action == 'edit':
                        self.assertIn('--draft=false', command)
                    elif action == 'view':
                        self.assertEqual(command[command.index('--json') + 1], 'isDraft,tagName')
                        return json.dumps(result)
                    else:
                        self.fail('Unexpected release action ' + action)
                    return ''

                expected = ['tag', 'create', 'download']
                with patch.object(r, 'run', side_effect=run):
                    if case in ('wrong files', 'hosted mismatch'):
                        with self.assertRaisesRegex(ValueError, 'hosted assets'):
                            r.publish(args)
                    else:
                        expected.extend(['edit', 'view'])
                        if case == 'success':
                            self.assertEqual(r.publish(args), result)
                        else:
                            with self.assertRaisesRegex(ValueError, 'publication not verified'):
                                r.publish(args)
                self.assertEqual(steps, expected)


if __name__ == '__main__':
    unittest.main()
