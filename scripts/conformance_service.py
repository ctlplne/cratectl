#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Run cratectl as two systemd services: install, use, crash, upgrade and go back.

This creates the user cratectl, two units and /usr/local/lib/cratectl,
/var/lib/cratectl and /etc/cratectl, so it runs on a disposable machine only.
"""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import pwd
import re
import shutil
import ssl
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
import uuid

from qualification_contract import reviewed_check_count

ROOT = Path(__file__).resolve().parents[1]
LIBRARY, STATE, SETTINGS = Path('/usr/local/lib/cratectl'), Path('/var/lib/cratectl'), Path('/etc/cratectl')
INSTALLATION, UNITS = STATE / 'installation', Path('/etc/systemd/system')
SERVICES = ('cratectld', 'cratectld-worker')
BASE = 'https://localhost:38443'
RUN = uuid.uuid4().hex[:10]
DATABASE = 'cratectl_service_' + RUN
AS_ROOT = [] if os.geteuid() == 0 else ['sudo', '-n']
AS_SERVICE = [*AS_ROOT, 'runuser', '-u', 'cratectl', '--'] if os.geteuid() == 0 else ['sudo', '-n', '-u', 'cratectl', '--']
checks, measured = [], {}


def check(label, condition, detail=''):
    if not condition:
        raise AssertionError(f'{label} {detail}'.strip())
    checks.append(label)


def command(argv, environment=None, cwd=None, data=None, ok=True, timeout=180):
    env = {key: value for key, value in os.environ.items() if not key.startswith('CRATECTL_')}
    done = subprocess.run([str(part) for part in argv], env={**env, **(environment or {})}, cwd=cwd or tempfile.gettempdir(),
                          input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)
    if (done.returncode == 0) != ok:
        raise AssertionError(f'{Path(str(argv[len(AS_ROOT) if argv[:len(AS_ROOT)] == AS_ROOT else 0])).name} ended with {done.returncode}: '
                             + redacted(done.stdout + done.stderr)[-1500:])
    return done.stdout


def redacted(text):
    for secret in secrets:
        text = text.replace(secret, '[redacted]')
    return text


def root(*argv, **options):
    return command([*AS_ROOT, *argv], **options)


def named(dsn, database):
    return urllib.parse.urlunsplit(urllib.parse.urlsplit(dsn)._replace(path='/' + database))


def psql(query, database=None):
    program = ROOT / '.cache/postgresql-16.15-install/bin/psql'
    owner = urllib.parse.urlsplit(os.environ['CRATECTL_OWNER_DSN'])
    return command([program if program.exists() else 'psql', '-X', '-v', 'ON_ERROR_STOP=1', '-At', '-c', query],
                   {'PGHOST': owner.hostname, 'PGPORT': str(owner.port), 'PGUSER': urllib.parse.unquote(owner.username),
                    'PGPASSWORD': urllib.parse.unquote(owner.password), 'PGDATABASE': database or owner.path[1:]}).strip()


def service(name, *properties):
    lines = root('systemctl', 'show', name, *('--property=' + p for p in properties)).splitlines()
    return dict(line.split('=', 1) for line in lines)


def ready(limit=60):
    began = time.monotonic()
    context = ssl.create_default_context(cadata=root('cat', INSTALLATION / 'ca.crt'))
    while time.monotonic() - began < limit:
        try:
            with urllib.request.urlopen(BASE + '/health/ready', context=context, timeout=2) as response:
                if response.status == 200:
                    return round(time.monotonic() - began, 2)
        except OSError:
            pass
        time.sleep(0.05)
    raise AssertionError('the service is not ready: ' + redacted(root('journalctl', '--unit=cratectld', '--lines=30', '--output=cat')))


def api(path, method='GET', body=None, key=None, ok=True):
    argv = [*AS_SERVICE, LIBRARY / 'current/cratectl', '--config', INSTALLATION / 'client.json', '--path', path, '--method', method]
    if body is not None:
        command([*AS_SERVICE, 'sh', '-c', 'umask 077; cat > "$1"', 'sh', STATE / 'request.json'], data=json.dumps(body))
        argv += ['--body-file', STATE / 'request.json']
    if key:
        argv += ['--idempotency-key', key]
    out = command(argv, ok=ok)
    return json.loads(out) if ok and out.strip() else out


def install(directory, version):
    """Put a version beside the others. Nothing uses it until activate."""
    target = LIBRARY / version
    root('install', '-d', '-m', '0755', target)
    root('install', '-m', '0755', *(directory / name for name in ('cratectl', 'cratectld')), target)


def activate(version):
    root('ln', '--symbolic', '--force', '--no-dereference', version, LIBRARY / 'current')


def restart():
    began = time.monotonic()
    root('systemctl', 'restart', *SERVICES)
    ready()
    return round(time.monotonic() - began, 2)


def jobs_done(limit=60):
    until = time.monotonic() + limit
    while time.monotonic() < until:
        jobs = api('/api/v1/jobs?limit=100')['items']
        if jobs and all(job['state'] == 'succeeded' for job in jobs):
            return jobs
        time.sleep(0.2)
    raise AssertionError('the worker did not finish: ' + str(sorted({job['state'] for job in jobs})))


def journey(arguments):
    global secrets
    owner_dsn, runtime_dsn = (named(os.environ[name], DATABASE) for name in ('CRATECTL_OWNER_DSN', 'CRATECTL_DSN'))
    secrets += [urllib.parse.unquote(urllib.parse.urlsplit(dsn).password) for dsn in (owner_dsn, runtime_dsn)]
    psql('CREATE DATABASE ' + DATABASE)

    # Install the older version, as the guide says.
    install(arguments.previous, 'previous')
    install(arguments.binaries, 'candidate')
    activate('previous')
    root('install', '-D', '-m', '0644', ROOT / 'deploy/systemd/cratectl.sysusers', '/etc/sysusers.d/cratectl.conf')
    root('systemd-sysusers')
    root('install', '-d', '-m', '0700', '-o', 'cratectl', '-g', 'cratectl', STATE)
    for name in SERVICES:
        root('install', '-m', '0644', ROOT / f'deploy/systemd/{name}.service', UNITS)
        findings = root('systemd-analyze', 'verify', UNITS / f'{name}.service')
        check(f'systemd accepts the unit {name}', findings.strip() == '', findings)
    account = pwd.getpwnam('cratectl')
    check('the services have an account of their own that nobody can log in to',
          0 < account.pw_uid < 1000 and account.pw_shell.endswith('nologin'), str(account))
    root('systemctl', 'daemon-reload')
    began = time.monotonic()
    receipt = json.loads(command([*AS_SERVICE, 'env', 'CRATECTL_OWNER_DSN=' + owner_dsn, 'CRATECTL_DSN=' + runtime_dsn,
                                  LIBRARY / 'current/cratectld', 'init', '--directory', INSTALLATION, '--tenant', 'first-team']))
    secrets += [root('cat', INSTALLATION / name).strip() for name in ('admin.token', 'worker.token')]
    root('systemctl', 'enable', '--now', *SERVICES)
    ready()
    authority = hashlib.sha256(ssl.PEM_cert_to_DER_cert(root('cat', INSTALLATION / 'ca.crt'))).hexdigest()
    check('the receipt names the authority that the server is trusted by', receipt['ca_sha256'] == authority)
    measured['empty database to running services seconds'] = round(time.monotonic() - began, 1)
    check('both services run and start with the machine',
          all(service(name, 'ActiveState', 'UnitFileState') == {'ActiveState': 'active', 'UnitFileState': 'enabled'} for name in SERVICES))

    # The services hold no rights that they do not need.
    for name in SERVICES:
        process = int(service(name, 'MainPID')['MainPID'])
        status = dict(re.findall(r'(?m)^(\w+):\s+(\S+)', root('cat', f'/proc/{process}/status')))
        check(f'{name} runs as its account without capabilities or new privileges and with a system call filter',
              status['Uid'] == str(account.pw_uid) and int(status['CapEff'], 16) == int(status['CapBnd'], 16) == 0
              and status['NoNewPrivs'] == '1' and status['Seccomp'] == '2', str(status))
        mounts = root('cat', f'/proc/{process}/mountinfo').splitlines()
        writable = {m.split()[4] for m in mounts if m.split()[5].split(',')[0] == 'rw'}
        check(f'{name} can write to its state and to nothing else of the machine',
              str(STATE) in writable and not writable & {'/', '/etc', '/usr', '/home', '/root', '/var', '/boot'}, str(sorted(writable)))
        exposure = float(re.search(r'Overall exposure level for \S+: ([0-9.]+)', root('systemd-analyze', '--no-pager', 'security', name + '.service'))[1])
        check(f'systemd rates the exposure of {name} below 2 of 10', exposure < 2, str(exposure))
        measured[name + ' exposure'] = exposure

    # A person publishes and installs with stock npm.
    api('/api/v1/repositories', 'POST', {'name': 'packages', 'format': 'npm'}, 'service-packages')
    with tempfile.TemporaryDirectory(prefix='cratectl-service-') as folder:
        home = Path(folder)
        command([*AS_SERVICE, LIBRARY / 'current/cratectl', 'npm-config', '--config', INSTALLATION / 'client.json', '--repository', 'packages', '--output', STATE / 'npmrc'])
        trust = home / 'ca.crt'
        trust.write_text(root('cat', INSTALLATION / 'ca.crt'))
        lines = [f'cafile={trust}' if line.startswith('cafile') else line for line in root('cat', STATE / 'npmrc').splitlines()]
        npmrc = home / 'npmrc'
        npmrc.touch(0o600)
        npmrc.write_text('\n'.join(lines) + '\n')
        npm = {'HOME': str(home), 'NPM_CONFIG_USERCONFIG': str(npmrc), 'NPM_CONFIG_CACHE': str(home / 'cache'), 'NPM_CONFIG_AUDIT': 'false',
               'NPM_CONFIG_FUND': 'false', 'NPM_CONFIG_UPDATE_NOTIFIER': 'false'}

        def publish(version):
            package = home / ('package-' + version)
            package.mkdir()
            (package / 'package.json').write_text(json.dumps({'name': 'cratectl-service-words', 'version': version, 'license': 'MIT', 'main': 'index.js'}))
            (package / 'index.js').write_text(f'module.exports = {json.dumps(version)};\n')
            command(['npm', 'publish', '--ignore-scripts', '--access', 'public'], npm, package)

        def installs(version):
            consumer = Path(tempfile.mkdtemp(prefix='consumer-', dir=home))
            command(['npm', 'install', '--ignore-scripts', 'cratectl-service-words@' + version], {**npm, 'NPM_CONFIG_CACHE': str(consumer / 'cache')}, consumer)
            return command(['node', '-p', 'require("cratectl-service-words")'], cwd=consumer).strip() == version

        publish('1.0.0')
        check('stock npm publishes to the service and installs from it', installs('1.0.0'))
        check('the worker service finishes the jobs of the publication', len(jobs_done()) >= 2)

        # Both processes die at once.
        before = {name: service(name, 'MainPID', 'NRestarts') for name in SERVICES}
        root('systemctl', 'kill', '--signal=SIGKILL', *SERVICES)
        until = time.monotonic() + 30
        while any(service(name, 'MainPID')['MainPID'] in ('0', before[name]['MainPID']) for name in SERVICES) and time.monotonic() < until:
            time.sleep(0.05)
        measured['ready after a kill seconds'] = ready()
        check('systemd starts killed services again', all(service(name, 'ActiveState', 'NRestarts') == {
            'ActiveState': 'active', 'NRestarts': str(int(before[name]['NRestarts']) + 1)} for name in SERVICES))
        check('the package is there after the kill', installs('1.0.0'))

        # The database is not there yet when the machine starts.
        root('systemctl', 'stop', *SERVICES)
        check('stopped services ended by themselves', all(service(name, 'Result', 'ActiveState') == {'Result': 'success', 'ActiveState': 'inactive'} for name in SERVICES))
        psql(f'ALTER DATABASE {DATABASE} WITH ALLOW_CONNECTIONS false')
        root('systemctl', 'start', '--no-block', *SERVICES)
        time.sleep(8)
        waiting = {name: service(name, 'ActiveState', 'NRestarts') for name in SERVICES}
        psql(f'ALTER DATABASE {DATABASE} WITH ALLOW_CONNECTIONS true')
        ready()
        check('services that start before the database wait for it', all(int(state['NRestarts']) > 2 and state['ActiveState'] != 'failed' for state in waiting.values()), str(waiting))

        # Upgrade and go back.
        plan = command([*AS_SERVICE, 'env', 'CRATECTL_OWNER_DSN=' + owner_dsn, LIBRARY / 'candidate/cratectld', 'migrate', '--plan'])
        same_schema = json.loads(plan).get('pending') in ([], None)
        activate('candidate')
        command([*AS_SERVICE, 'env', 'CRATECTL_OWNER_DSN=' + owner_dsn, LIBRARY / 'current/cratectld', 'migrate'])
        measured['upgrade downtime seconds'] = restart()
        running = root('readlink', f"/proc/{service('cratectld', 'MainPID')['MainPID']}/exe").strip()
        check('the candidate runs after the upgrade', running == str(LIBRARY / 'candidate/cratectld'), running)
        check('the package of the older version installs from the candidate', installs('1.0.0'))
        publish('2.0.0')
        if same_schema:
            activate('previous')
            restart()
            check('the older version serves again after going back, with what the candidate stored', installs('2.0.0') and installs('1.0.0'))
            activate('candidate')
            restart()
        check('everything is there at the end', installs('1.0.0') and installs('2.0.0'))
    jobs_done()
    for name in SERVICES:
        log = root('journalctl', '--unit=' + name, '--output=cat')
        check(f'the log of {name} holds no credential', log and not any(secret in log for secret in secrets))


def remove():
    for argv in (['systemctl', 'disable', '--now', *SERVICES], ['rm', '-f', *(UNITS / f'{name}.service' for name in SERVICES), '/etc/sysusers.d/cratectl.conf'],
                 ['rm', '-rf', '/usr/local/lib/cratectl', '/var/lib/cratectl', '/etc/cratectl'], ['systemctl', 'daemon-reload'], ['userdel', 'cratectl']):
        subprocess.run([*AS_ROOT, *map(str, argv)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60, check=False)
    try:
        psql(f'DROP DATABASE IF EXISTS {DATABASE} WITH (FORCE)')
    except AssertionError:
        print('The database stays: ' + DATABASE)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binaries', type=Path, required=True, help='directory with the candidate')
    parser.add_argument('--previous', type=Path, required=True, help='directory with the version to upgrade from')
    arguments = parser.parse_args()
    hosted = os.environ.get('GITHUB_ACTIONS') == 'true' and os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted'
    if not hosted and os.environ.get('CRATECTL_DISPOSABLE_HOST') != 'yes':
        raise SystemExit('This installs services. Run it on a disposable machine, with CRATECTL_DISPOSABLE_HOST=yes.')
    if platform.system() != 'Linux' or not Path('/run/systemd/system').is_dir():
        raise SystemExit('Linux with a running systemd is required.')
    if any(path.exists() for path in (LIBRARY, STATE, SETTINGS)):
        raise SystemExit('cratectl is installed here already.')
    for name in ('npm', 'node'):
        if not shutil.which(name):
            raise SystemExit('stock ' + name + ' is required')
    arguments.binaries, arguments.previous = arguments.binaries.resolve(), arguments.previous.resolve()
    result = {'run': RUN, 'date': datetime.datetime.now(datetime.timezone.utc).date().isoformat(), 'platform': platform.platform(),
              'systemd': command(['systemctl', '--version']).splitlines()[0]}
    try:
        journey(arguments)
        if len(checks) != reviewed_check_count('SERVICE_CHECKS'):
            raise AssertionError(f'{len(checks)} checks passed; review SERVICE_CHECKS in scripts/ci/campaign_reports.py')
        result['status'] = 'passed'
    except Exception as error:
        result['status'], result['failure'] = 'failed', redacted(f'{type(error).__name__}: {error}')
        for name in SERVICES:
            print(redacted(subprocess.run([*AS_ROOT, 'journalctl', '--unit=' + name, '--lines=20', '--output=cat'], capture_output=True, text=True, timeout=60).stdout))
    finally:
        remove()
    print(json.dumps({**result, 'measured': measured, 'checks': checks}, indent=1))
    if result['status'] != 'passed':
        raise SystemExit(1)
    print(f'PASS: {len(checks)} checks of cratectl as systemd services')


secrets = []
if __name__ == '__main__':
    main()
