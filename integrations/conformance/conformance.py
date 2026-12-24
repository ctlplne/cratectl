#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Check a running cratectl installation with the package managers' own clients.

    python3 conformance.py --url https://packages.example.test \\
        --admin-token-file /private/admin.token --report report.json

It needs Python 3.11 and the clients of the formats to check, and nothing of
cratectl's source. README.md describes the checks, the report and how to add a
format.
"""
import argparse
import datetime
import importlib.util
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import uuid

# The contract's version. A change of a check's meaning raises the first number,
# a new check or format the second, and a repair the third.
VERSION = '1.0.0'
CHECKS = (
    ('exact-content', 'A writer publishes a version, and a reader gets exactly its content.'),
    ('versions-side-by-side', 'A second version is served beside the first.'),
    ('immutable-version', 'A published version cannot be replaced with other content.'),
    ('reader-cannot-publish', 'A reader is refused when it publishes, and nothing of it is served.'),
    ('stranger-refused', 'An actor without a grant neither reads nor publishes in a restricted repository.'),
    ('invalid-credential-refused', 'A made-up credential reads nothing.'),
    ('group-serves-member', 'A group serves its member\'s versions to a reader of both.'),
    ('group-keeps-member-closed', 'A group that anybody may open does not open a restricted member.'),
    ('denied-version-withheld', 'A version that an administrator denied is refused, through the group as well, and its neighbour is not.'),
    ('allowed-version-returns', 'The version is served again once it is allowed.'),
    ('withdrawn-grant-refused', 'An actor whose grant was withdrawn is refused at once.'),
    ('revoked-credential-refused', 'A revoked credential is refused at once, and other credentials go on working.'),
)


# Repositories to retire when the run ends, groups before their members.
CREATED = []


class Refused(Exception):
    """The client could not do what it was asked to."""


class NotApplicable(Exception):
    """The format or the set-up rules a check out. The reason is reported."""


class Failed(Exception):
    """The installation broke the contract."""


class Session:
    """What a format's functions may use: the installation's address, a private
    empty directory for each call and a way to run the stock client."""

    def __init__(self, url, ca_file, timeout):
        self.url, self.ca_file, self.timeout = url.rstrip('/'), ca_file, timeout
        parts = urllib.parse.urlsplit(self.url)
        self.secure, self.host = parts.scheme == 'https', parts.netloc
        self.root = Path(tempfile.mkdtemp(prefix='cratectl-conformance-'))
        self.secrets, self.last_output = [], ''
        self.context = ssl.create_default_context(cafile=ca_file) if self.secure else None

    def directory(self):
        return Path(tempfile.mkdtemp(dir=self.root))

    def client(self, name):
        found = shutil.which(name)
        if not found:
            raise NotApplicable('the client %s is not installed' % name)
        return found

    def hide(self, text):
        for secret in self.secrets:
            text = text.replace(secret, '[redacted]')
        return text

    def run(self, command, cwd, env=None, stdin=None):
        """Run a client without the caller's environment, so that no proxy or
        configuration of the caller changes the result."""
        environment = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': str(cwd), 'TMPDIR': str(cwd), 'LANG': 'C.UTF-8', 'NO_PROXY': '*', 'no_proxy': '*'}
        for name in ('JAVA_HOME', 'RUSTUP_HOME', 'DOTNET_ROOT', 'SYSTEMROOT'):
            if name in os.environ:
                environment[name] = os.environ[name]
        environment.update({k: str(v) for k, v in (env or {}).items()})
        try:
            done = subprocess.run([str(c) for c in command], cwd=cwd, env=environment, input=stdin, capture_output=True, text=True, errors='replace', timeout=self.timeout)
        except subprocess.TimeoutExpired:
            raise Failed('%s did not end within %d seconds' % (Path(command[0]).name, self.timeout)) from None
        self.last_output = self.hide((done.stdout + done.stderr)[-4000:])
        if done.returncode:
            raise Refused(self.last_output)
        return done.stdout

    def http(self, method, path, token, body=None, headers=None):
        """One direct request. Returns the status and the body."""
        request = urllib.request.Request(self.url + path, data=body, method=method, headers={'Authorization': 'Bearer ' + token, **(headers or {})})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), *([urllib.request.HTTPSHandler(context=self.context)] if self.secure else []))
        try:
            with opener.open(request, timeout=self.timeout) as answer:
                return answer.status, answer.read()
        except urllib.error.HTTPError as error:
            return error.code, error.read()


class Administrator:
    def __init__(self, session, token):
        self.session, self.token = session, token

    def call(self, method, path, body=None):
        headers = {'Content-Type': 'application/json'}
        if method != 'GET':
            headers['Idempotency-Key'] = 'conformance-' + uuid.uuid4().hex
        code, raw = self.session.http(method, '/api/v1/' + path, self.token, None if body is None else json.dumps(body).encode(), headers)
        if code // 100 != 2:
            raise RuntimeError('%s %s answered %d: %s' % (method, path, code, self.session.hide(raw[:400].decode(errors='replace'))))
        return json.loads(raw or b'null')

    def repository(self, name, form, mode, access, members=()):
        self.call('POST', 'repositories', {'name': name, 'format': form, 'mode': mode, 'access': access, 'settings': {'members': list(members)} if members else {}})

    def grant(self, repository, actor, read, write):
        self.call('PUT', 'repositories/%s/grants' % repository, {'actor': actor, 'read': read, 'write': write})

    def artifacts(self, repository):
        return self.call('GET', 'repositories/%s/artifacts?limit=1000' % repository)['items']


class Actor:
    def __init__(self, administrator, name, role):
        expires = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=6)
        issued = administrator.call('POST', 'credentials', {'actor': name, 'role': role, 'expires_at': expires.strftime('%Y-%m-%dT%H:%M:%SZ'), 'description': 'cratectl conformance suite'})
        self.name, self.id, self.token = name, issued['id'], issued['token']
        administrator.session.secrets.append(self.token)


def expect_refusal(what, action):
    try:
        got = action()
    except Refused:
        return
    raise Failed('%s: the client succeeded%s' % (what, ' and got %r' % got if isinstance(got, str) else ''))


def expect_content(what, action, wanted):
    try:
        got = action()
    except Refused as error:
        raise Failed('%s: the client was refused\n%s' % (what, error)) from None
    if got != wanted:
        raise Failed('%s: the client got %r, not %r' % (what, got[:200], wanted))


def check_format(form, session, administrator, run, actors):
    """Run the contract for one format. Each check starts from what the earlier
    ones left, and a check that needs a failed one is reported as not run."""
    vault, group = 'conf-%s-%s' % (run, form.NAME), 'conf-%s-%s-all' % (run, form.NAME)
    writer, reader, stranger = actors
    created = []
    administrator.repository(vault, form.FORMAT, 'hosted', 'restricted')
    created.append(vault)
    administrator.repository(group, form.FORMAT, 'group', 'tenant', [vault])
    created.append(group)
    administrator.grant(vault, writer.name, True, True)
    administrator.grant(vault, reader.name, True, False)
    name = form.package('conf' + run)
    one, two = 'first words %s\n' % run, 'second words %s\n' % run

    def publish(actor, version, text):
        form.publish(session, vault, getattr(actor, 'token', actor), name, version, text)

    def fetch(actor, version, repository=vault):
        return form.fetch(session, repository, getattr(actor, 'token', actor), name, version)

    def exact_content():
        try:
            publish(writer, '1.0.0', one)
        except Refused as error:
            raise Failed('a writer was refused\n%s' % error) from None
        expect_content('a reader', lambda: fetch(reader, '1.0.0'), one)

    def side_by_side():
        try:
            publish(writer, '1.1.0', two)
        except Refused as error:
            raise Failed('a writer was refused\n%s' % error) from None
        expect_content('the second version', lambda: fetch(reader, '1.1.0'), two)
        expect_content('the first version', lambda: fetch(reader, '1.0.0'), one)

    def immutable():
        if getattr(form, 'MUTABLE', ''):
            raise NotApplicable(form.MUTABLE)
        expect_refusal('publishing 1.0.0 again with other content', lambda: publish(writer, '1.0.0', 'replaced\n'))
        expect_content('the version afterwards', lambda: fetch(reader, '1.0.0'), one)

    def reader_cannot_publish():
        expect_refusal('a reader publishing', lambda: publish(reader, '1.2.0', 'intruder\n'))
        expect_refusal('reading what it published', lambda: fetch(administrator, '1.2.0'))

    def stranger_refused():
        expect_refusal('a stranger reading', lambda: fetch(stranger, '1.0.0'))
        expect_refusal('a stranger publishing', lambda: publish(stranger, '1.2.0', 'intruder\n'))
        expect_refusal('reading what it published', lambda: fetch(administrator, '1.2.0'))

    def invalid_credential():
        expect_refusal('a made-up credential', lambda: fetch(uuid.uuid4().hex * 2, '1.0.0'))

    def decide(decision):
        found = [a for a in administrator.artifacts(vault) if form.governs(a['path'], name, '1.0.0')]
        if len(found) != 1:
            raise Failed('expected one artifact that stands for version 1.0.0, found %s' % [a['path'] for a in found])
        administrator.call('PUT', 'repositories/%s/decisions' % vault, {'path': found[0]['path'], 'digest': found[0]['digest'], 'decision': decision})

    def denied():
        decide('denied')
        for repository in (vault, group):
            expect_refusal('a denied version through ' + repository, lambda: fetch(reader, '1.0.0', repository))
            expect_content('its neighbour through ' + repository, lambda: fetch(reader, '1.1.0', repository), two)

    def allowed():
        decide('allowed')
        for repository in (vault, group):
            expect_content('an allowed version through ' + repository, lambda: fetch(reader, '1.0.0', repository), one)

    def withdrawn():
        administrator.grant(vault, reader.name, False, False)
        for repository in (vault, group):
            expect_refusal('a withdrawn reader through ' + repository, lambda: fetch(reader, '1.0.0', repository))
        administrator.grant(vault, reader.name, True, False)
        expect_content('a reader that was granted again', lambda: fetch(reader, '1.0.0'), one)

    def revoked():
        guest = Actor(administrator, 'conf-%s-%s-guest' % (run, form.NAME), 'reader')
        administrator.grant(vault, guest.name, True, False)
        expect_content('the guest before', lambda: fetch(guest, '1.0.0'), one)
        administrator.call('POST', 'credentials/%s/revoke' % guest.id, {})
        expect_refusal('a revoked credential', lambda: fetch(guest, '1.0.0'))
        expect_content('the reader afterwards', lambda: fetch(reader, '1.0.0'), one)

    steps = {
        'exact-content': exact_content, 'versions-side-by-side': side_by_side, 'immutable-version': immutable, 'reader-cannot-publish': reader_cannot_publish,
        'stranger-refused': stranger_refused, 'invalid-credential-refused': invalid_credential,
        'group-serves-member': lambda: expect_content('a reader through the group', lambda: fetch(reader, '1.0.0', group), one),
        'group-keeps-member-closed': lambda: expect_refusal('a stranger through the group', lambda: fetch(stranger, '1.0.0', group)),
        'denied-version-withheld': denied, 'allowed-version-returns': allowed, 'withdrawn-grant-refused': withdrawn, 'revoked-credential-refused': revoked,
    }
    # Without these two, a refusal would prove nothing.
    basis = {'exact-content', 'versions-side-by-side'}
    results, broken = [], None
    try:
        for check, _ in CHECKS:
            started = time.monotonic()
            result = {'check': check, 'result': 'passed'}
            if broken:
                result.update(result='not-run', reason='it builds on %s, which did not pass' % broken)
            else:
                try:
                    steps[check]()
                except NotApplicable as reason:
                    result.update(result='not-applicable', reason=str(reason))
                except Failed as error:
                    result.update(result='failed', reason=session.hide(str(error))[-4000:])
                except Exception as error:  # A fault of the suite or its set-up is no pass either.
                    result.update(result='error', reason=session.hide(''.join(traceback.format_exception_only(error)))[-4000:])
                if result['result'] != 'passed' and check in basis:
                    broken = check
            result['seconds'] = round(time.monotonic() - started, 2)
            results.append(result)
    finally:
        CREATED.extend(reversed(created))
    return results


def load(path):
    spec = importlib.util.spec_from_file_location('conformance_format_' + path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    missing = [n for n in ('NAME', 'FORMAT', 'CLIENTS', 'package', 'publish', 'fetch', 'governs') if not hasattr(module, n)]
    if missing:
        raise SystemExit('%s lacks %s; see README.md' % (path, ', '.join(missing)))
    return module


def clean(administrator):
    """Retire what the run made. cratectl keeps the bytes of removed repositories
    until an administrator collects them."""
    left = []
    for name in CREATED:
        try:
            administrator.call('PUT', 'repositories/%s/state' % name, {'action': 'remove', 'expected_revision': 0, 'reason': 'cratectl conformance suite ended'})
        except Exception as error:
            left.append('%s: %s' % (name, error))
    return left


def main(argv=None):
    here = Path(__file__).resolve().parent
    known = {p.stem: p for p in sorted((here / 'formats').glob('*.py'))}
    parser = argparse.ArgumentParser(description='Check a running cratectl installation with stock package clients.', epilog='Exit status: 0 if every selected format passed, 1 if a check failed, 2 if something was not checked.')
    parser.add_argument('--url', help='public address of the installation')
    parser.add_argument('--admin-token-file', help='private file with the token of a tenant administrator')
    parser.add_argument('--ca-file', help='certificate authority of the installation, if the system does not trust it')
    parser.add_argument('--format', action='append', choices=sorted(known), help='check this format only; may be repeated')
    parser.add_argument('--format-file', action='append', default=[], type=Path, help='check a format described by this file as well')
    parser.add_argument('--report', type=Path, help='write a JSON report to this new file')
    parser.add_argument('--timeout', type=int, default=300, help='seconds that one client command may take')
    parser.add_argument('--keep', action='store_true', help='keep the repositories and credentials of the run')
    parser.add_argument('--list', action='store_true', help='list the checks and formats')
    parser.add_argument('--version', action='version', version=VERSION)
    options = parser.parse_args(argv)
    if options.list:
        for check, text in CHECKS:
            print('%-28s %s' % (check, text))
        print('formats: ' + ', '.join(sorted(known)))
        return 0
    if not options.url or not options.admin_token_file:
        parser.error('--url and --admin-token-file are required')
    if options.report and options.report.exists():
        parser.error('%s exists' % options.report)
    names = options.format or ([] if options.format_file else sorted(known))
    forms = [load(known[n]) for n in names] + [load(p) for p in options.format_file]
    session = Session(options.url, options.ca_file and os.path.abspath(options.ca_file), options.timeout)
    token = Path(options.admin_token_file).read_text().strip()
    session.secrets.append(token)
    administrator = Administrator(session, token)
    run = uuid.uuid4().hex[:8]
    report = {'suite': 'cratectl-conformance', 'suite_version': VERSION, 'run': run, 'installation': session.url, 'started_at': datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'), 'formats': []}
    actors = []
    try:
        identity = administrator.call('GET', 'session')
        if identity['role'] != 'admin':
            raise SystemExit('the token must belong to a tenant administrator')
        report['installation_formats'] = identity['formats']
        for role, name in (('writer', 'writer'), ('reader', 'reader'), ('writer', 'stranger')):
            actors.append(Actor(administrator, 'conf-%s-%s' % (run, name), role))
        for form in forms:
            entry = {'format': form.NAME, 'clients': {}, 'checks': []}
            report['formats'].append(entry)
            try:
                if form.FORMAT not in identity['formats']:
                    raise NotApplicable('the installation does not offer the format ' + form.FORMAT)
                if hasattr(form, 'requires'):
                    form.requires(session)
                for client, command in form.CLIENTS:
                    path = session.client(command[0])
                    lines = [l.strip() for l in (session.run([path, *command[1:]], session.directory()) or session.last_output).splitlines() if l.strip()]
                    entry['clients'][client] = lines[0][:200] if lines else ''
            except (NotApplicable, Refused) as reason:
                entry['not_checked'] = session.hide(str(reason))[-1000:]
                print('%-10s not checked: %s' % (form.NAME, entry['not_checked'].splitlines()[0]))
                continue
            entry['checks'] = check_format(form, session, administrator, run, actors)
            for result in entry['checks']:
                print('%-10s %-28s %s%s' % (form.NAME, result['check'], result['result'], ': ' + result['reason'].splitlines()[0] if 'reason' in result else ''), flush=True)
    finally:
        if not options.keep:
            left = clean(administrator)
            for actor in actors:
                try:
                    administrator.call('POST', 'credentials/%s/revoke' % actor.id, {})
                except Exception as error:
                    left.append('%s: %s' % (actor.name, error))
            if left:
                report['left_behind'] = [session.hide(l) for l in left]
                print('left behind: ' + '; '.join(report['left_behind']), file=sys.stderr)
        shutil.rmtree(session.root, ignore_errors=True)
    results = [c['result'] for f in report['formats'] for c in f['checks']]
    report['finished_at'] = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    report['totals'] = {r: results.count(r) for r in ('passed', 'failed', 'error', 'not-run', 'not-applicable')}
    report['formats_not_checked'] = [f['format'] for f in report['formats'] if 'not_checked' in f]
    if {'failed', 'error'} & set(results):
        report['verdict'] = 'failed'
    elif report['formats_not_checked'] or not results:
        report['verdict'] = 'incomplete'
    else:
        report['verdict'] = 'passed'
    if options.report:
        with open(os.open(options.report, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'w') as out:
            json.dump(report, out, indent=2)
            out.write('\n')
    print('%s: %s' % (report['verdict'], ', '.join('%d %s' % (n, r) for r, n in report['totals'].items() if n) or 'nothing checked'))
    return {'passed': 0, 'failed': 1, 'incomplete': 2}[report['verdict']]


if __name__ == '__main__':
    # A format file imports these names from here, whichever way this was run.
    sys.modules.setdefault('conformance', sys.modules[__name__])
    sys.exit(main())
