#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Invalid profiles cannot become empty passing campaigns or touch a database."""
import ast
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).with_name('conformance.py')
MAVEN_HELPERS = ('maven', 'run_maven', 'maven_central_limited')


def load(*functions):
    """The fixture's imports, Maven retry patterns and named functions,
    without its database/bootstrap module body."""
    source = ast.parse(SCRIPT.read_text())
    body = [node for node in source.body if isinstance(node, (ast.Import, ast.ImportFrom))
            or isinstance(node, ast.FunctionDef) and node.name in functions
            or isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id.startswith('MAVEN_') for target in node.targets)]
    namespace = {}
    exec(compile(ast.Module(body=body, type_ignores=[]), str(SCRIPT), 'exec'), namespace)
    return namespace


class ConformanceProfile(unittest.TestCase):
    def test_actual_maven_version_gate_with_a_client_stand_in(self):
        # Load the real fixture's imports and function, without running its
        # database/bootstrap module body or any JVM command.
        namespace = load(*MAVEN_HELPERS)

        class IdentityObserved(Exception):
            pass

        for observed, accepted in [('Apache Maven 3.10.0 (native build)\n', True),
                                   ('\x1b[1mApache Maven 3.10.0\x1b[0m\n', True),
                                   ('Apache Maven 3.9.9 (unexpected build)\n', False),
                                   ('Apache Maven development\n', False)]:
            with self.subTest(observed=observed), tempfile.TemporaryDirectory(prefix='cratectl-maven-identity-') as directory:
                root = Path(directory)
                (root / '.cache').mkdir()
                archive = root / '.cache/apache-maven-3.10.0-bin.tar.gz'
                archive.write_bytes(b'owned distribution stand-in; never executed')
                pin = {'maven': {'version': '3.10.0', 'sha512': hashlib.sha512(archive.read_bytes()).hexdigest()}}
                pins = root / 'docs/qualification/jvm-clients.json'
                pins.parent.mkdir(parents=True)
                pins.write_text(json.dumps(pin))
                calls = []

                def run(arguments, *_):
                    calls.append(arguments)
                    if arguments[-1] == '--version':
                        return observed
                    raise AssertionError('stand-in must stop before package commands')

                def check(name, condition):
                    self.assertTrue(condition, name)

                def repository(*_):
                    pass

                class Stages(list):
                    def append(self, stage):
                        super().append(stage)
                        raise IdentityObserved()

                # Stop at the first completed stage, before deployment starts.
                class Result(dict):
                    def __setitem__(self, key, value):
                        if key == 'maven_cache_contract':
                            value['completed'] = Stages()
                        super().__setitem__(key, value)

                result = Result()
                namespace.update(ROOT=root, PRIVATE=root, result=result, repository=repository,
                                 tokens={'admin': 'owned-inert-stand-in'}, run=run, check=check, commands=[])
                with self.assertRaises(IdentityObserved if accepted else AssertionError):
                    namespace['maven']()
                self.assertEqual(len(calls), 1)
                self.assertEqual(result['maven_cache_contract']['completed'], ['client_identity'] if accepted else [])

    def test_maven_retries_only_a_central_rate_limit_before_cratectl_traffic(self):
        central = ('[ERROR] Could not transfer artifact org.apache.maven.plugins:maven-deploy-plugin:pom:3.1.4 '
                   'from/to central (https://repo.maven.apache.org/maven2): HTTP Status: 429\n')
        for label, outputs, attempts, pauses, succeeds in [
                ('one Central refusal, then success', [central, None], 2, [60], True),
                ('Central refuses every attempt', [central, central, central], 3, [60, 120], False),
                ('cratectl was reached', [central + 'Uploading to cratectl: http://127.0.0.1:38443/r/java/a.jar\n'], 1, [], False),
                ('a cratectl transfer failed', [central + 'Could not transfer artifact a:b:jar:1 from/to cratectl (http://127.0.0.1:38443/r/java/): status code: 409\n'], 1, [], False),
                ('another Maven failure', ['[ERROR] BUILD FAILURE: compilation error\n'], 1, [], False)]:
            with self.subTest(label):
                namespace = load(*MAVEN_HELPERS)
                commands, pauses_taken, remaining = [], [], list(outputs)

                def run(arguments, *_):
                    output = remaining.pop(0)
                    commands.append({'argv': arguments, 'output': output or 'BUILD SUCCESS'})
                    if output is not None:
                        raise AssertionError('mvn exited 1: ' + output[-3000:])
                    return 'BUILD SUCCESS'

                class Clock:
                    @staticmethod
                    def sleep(seconds):
                        pauses_taken.append(seconds)

                namespace.update(run=run, commands=commands, time=Clock)
                if succeeds:
                    self.assertEqual(namespace['run_maven'](['mvn'], 'work', {}), 'BUILD SUCCESS')
                else:
                    with self.assertRaises(AssertionError):
                        namespace['run_maven'](['mvn'], 'work', {})
                self.assertEqual(len(commands), attempts)
                self.assertEqual(pauses_taken, pauses)
                self.assertEqual([bool(c.get('retried_after_maven_central_rate_limit')) for c in commands], [True] * len(pauses) + [False] * (attempts - len(pauses)))

    def test_unknown_profile_and_flags_fail_before_reading_database_configuration(self):
        with tempfile.TemporaryDirectory(prefix='cratectl-profile-') as directory:
            env = dict(os.environ, CRATECTL_CONFORMANCE_DATABASE_FILE=str(Path(directory) / 'must-not-exist'))
            for arguments in [['unimplemented-profile'], ['gradle', '--require-cleen-build']]:
                result = subprocess.run([sys.executable, SCRIPT, *arguments], env=env, capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 2)
                self.assertIn('usage:', result.stderr)
                self.assertNotIn('Traceback', result.stderr)
                self.assertNotIn('must-not-exist', result.stderr)

    def test_help_needs_no_database_or_client_runtime(self):
        result = subprocess.run([sys.executable, SCRIPT, '--help'], env=dict(os.environ, CRATECTL_CONFORMANCE_DATABASE_FILE='/nonexistent/cratectl-profile'), capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0)
        self.assertIn('gradle', result.stdout)
        self.assertEqual(result.stderr, '')


if __name__ == '__main__':
    unittest.main()
