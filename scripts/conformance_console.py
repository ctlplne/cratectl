#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Owned real-database/browser journey. --serve holds a fixture for manual UI review."""
import argparse,datetime,gzip,hashlib,io,json,os,secrets,subprocess,tarfile,time,urllib.parse,urllib.request,uuid,zipfile
from pathlib import Path
from qualification_contract import candidate_binary_directory, candidate_artifact_names
from qualification_contract import CONSOLE_FOCUSED_SPECS, CONSOLE_TEST_COUNT, reviewed_check_count
from bounded_client import run_owned_client
parser=argparse.ArgumentParser();parser.add_argument('--require-clean-build',action='store_true');parser.add_argument('--serve',action='store_true');parser.add_argument('--binary-directory',type=Path,help='Owned candidate binary directory; defaults to bin without replacing active primary binaries');parser.add_argument('--workflow',choices=['all', *CONSOLE_FOCUSED_SPECS],default='all',help='Run the complete console or a selected real database/browser journey');parser.add_argument('--browser',choices=['chromium','firefox','webkit'],default='chromium',help='The engine of the browser');args=parser.parse_args()
ROOT=Path(__file__).resolve().parents[1];os.chdir(ROOT);RUN=uuid.uuid4().hex[:10];PRIVATE=ROOT/'.private/console-conformance'/RUN;PRIVATE.mkdir(parents=True,mode=0o700);PRIVATE.chmod(0o700)
BIN=candidate_binary_directory(args.binary_directory)
ARTIFACTS=[str((BIN/name).relative_to(ROOT))for name in ['cratectld','cratectl']]
env=dict(os.environ);runtime_env=dict(env)
for name in ['CRATECTL_OWNER_DSN','CRATECTL_DSN']:runtime_env.pop(name,None)
base='http://127.0.0.1:38443';processes={};logs={};checks=[];worker_controls=[];worker_command=[]
def settings(name):
    out={}
    for line in subprocess.check_output(['.cache/go/bin/go','version','-m',name],text=True).splitlines():
        p=line.strip().split('\t')
        if len(p)==2 and p[0]=='build'and '='in p[1]:k,v=p[1].split('=',1);out[k]=v
    return out
scope=['cmd','internal','scripts','web','api','go.mod','go.sum','Makefile']
result={'run':RUN,'candidate':subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),'source_scope':scope,'source_dirty':bool(subprocess.check_output(['git','status','--porcelain','--',*scope],text=True).strip()),'artifact_digests':{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest()for n in ARTIFACTS},'build_identity':{n:settings(n)for n in ARTIFACTS},'checks':checks,'topology':'Real Chromium, native registry/worker and nonowner forced-RLS PostgreSQL. An empty owned database and two newly provisioned tenants; explicit loopback-only HTTP development profile on port 38443.','limits':['This browser run exercises the explicit loopback HTTP test profile. Normal native TLS trust remains separately qualified; browser CA deployment and network/production PKI are not established by this run.','Only tested views and named interactions are qualified. Full console, all WCAG behavior/assistive technologies/native browsers, production packaging and complete product scope remain open.','Management repository/artifact pages use current grants/policy, scoped encrypted scan cursors, bounded live traversal and server search. This is not a multi-page snapshot or full native-format index qualification.']}
result['build_source_matches_candidate']=all(s.get('vcs.modified')=='false'and s.get('vcs.revision')==result['candidate']for s in result['build_identity'].values())
result['workflow']=args.workflow
if args.browser!='chromium':result['browser_engine']=args.browser
if args.workflow != 'all':
    result['limits'].append(f'This run selected only {args.workflow}. The complete console suite contains {CONSOLE_TEST_COUNT} tests.')
if args.workflow=='all':result['limits'].append('The Go export rendering, journal export and two checksum inspection/recovery workflows use owned management response stand-ins. The separate retired Go export journey uses the real registry. They verify rendering, explicit review, replay, privacy, pagination and precision behavior only. Actual database authorization, migration, durable fork/review state and exact evidence downloads have separate Go integration tests.')
def check(label,value):
    if not value:raise AssertionError(label)
    checks.append(label)
def private(path,data):
    p=PRIVATE/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data if isinstance(data,bytes)else json.dumps(data).encode());p.chmod(0o600);return p
def command(argv,runenv=env,cwd=ROOT):
    if Path(str(argv[0])).name=='playwright':
        # The full suite runs in serial batches. Each test retains its own
        # Playwright timeout, while the owned process group bounds each batch.
        timeout = 600 if args.workflow == 'all' else 300
        with (PRIVATE/'commands.log').open('ab')as log:
            code,_=run_owned_client(argv,cwd,runenv,timeout=timeout,poll_hook=worker_control,output_sink=log)
        if code:raise AssertionError('real browser suite failed; inspect its private report')
        return b''
    p=subprocess.run([str(a)for a in argv],env=runenv,cwd=cwd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=300)
    with (PRIVATE/'commands.log').open('ab')as log:log.write(p.stdout)
    if p.returncode:raise AssertionError('native fixture command failed: '+Path(str(argv[0])).name)
    return p.stdout
def start(name,argv):
    log=(PRIVATE/(name+'.log')).open('ab');logs[name]=log;processes[name]=subprocess.Popen([str(x)for x in argv],env=runtime_env,stdout=log,stderr=subprocess.STDOUT)
def stop(name):
    p=processes.pop(name,None)
    if p and p.poll()is None:
        p.terminate()
        try:p.wait(timeout=10)
        except subprocess.TimeoutExpired:p.kill();p.wait(timeout=5)
    if name in logs:logs.pop(name).close()
def worker_control():
    path=PRIVATE/'worker-control-request.json'
    if not path.exists():return
    if path.stat().st_size>4096:raise AssertionError('owned worker control input exceeded budget')
    request=json.loads(path.read_text());identity=str(uuid.UUID(request['id']));action=request['action']
    if worker_controls and worker_controls[-1]['id']==identity:return
    if action not in ['pause','resume']:raise AssertionError('owned worker control accepts pause/resume only')
    if action=='pause':stop('worker')
    elif 'worker'not in processes:start('worker',worker_command)
    response={'id':identity,'action':action,'state':'stopped'if action=='pause'else'running'}
    worker_controls.append(response);private('worker-control-reply.json',response)
try:
    if args.require_clean_build:check('console source and binaries match a clean candidate',not result['source_dirty']and result['build_source_matches_candidate'])
    owner=urllib.parse.urlsplit(env['CRATECTL_OWNER_DSN']);database='cratectl_console_'+RUN
    pgenv=dict(env,PGHOST=owner.hostname,PGPORT=str(owner.port or 5432),PGUSER=urllib.parse.unquote(owner.username),PGPASSWORD=urllib.parse.unquote(owner.password),PGDATABASE=owner.path.lstrip('/'))
    command([ROOT/'.cache/postgresql-16.15-install/bin/psql','-X','-v','ON_ERROR_STOP=1','-At','-c','CREATE DATABASE '+database],pgenv)
    def database_dsn(dsn):
        u=urllib.parse.urlsplit(dsn);return urllib.parse.urlunsplit((u.scheme,u.netloc,'/'+database,u.query,u.fragment))
    initial=dict(env,CRATECTL_OWNER_DSN=database_dsn(env['CRATECTL_OWNER_DSN']),CRATECTL_DSN=database_dsn(env['CRATECTL_DSN']))
    owner_config=private('database.json',{'owner':initial['CRATECTL_OWNER_DSN'],'runtime':initial['CRATECTL_DSN']})
    receipt=json.loads(command([BIN/'cratectld','init','--directory',PRIVATE/'installation','--tenant','console-a'],initial))
    for identity,tenant,role in [('reader','console-a','reader'),('writer','console-a','writer'),('repair-admin','console-a','admin'),('schedule-admin','console-a','admin'),('schedule-recovery','console-a','admin'),('retention-admin','console-a','admin'),('retention-recovery','console-a','admin'),('retention-auto-admin','console-a','admin'),('retention-auto-recovery','console-a','admin'),('hold-admin','console-a','admin'),('hold-recovery','console-a','admin'),('case-admin','console-a','admin'),('case-recovery','console-a','admin'),('matter-admin','console-a','admin'),('matter-approver','console-a','admin'),('matter-recovery','console-a','admin'),('native-admin','console-a','admin'),('native-reader','console-a','reader'),('native-writer','console-a','writer'),('nuget-admin','console-a','admin'),('nuget-reader','console-a','reader'),('helm-admin','console-a','admin'),('helm-reader','console-a','reader'),('staging-admin','console-a','admin'),('cas-admin','console-a','admin'),('go-export-admin','console-a','admin'),('credential-admin','console-a','admin'),('credential-target','console-a','reader'),('credential-grace','console-a','reader'),('gallery-admin','console-galleries','admin'),('views-admin','console-views','admin'),('other','console-b','admin')]:
        command([BIN/'cratectld','provision','--tenant',tenant,'--actor',identity,'--role',role,'--token-file',PRIVATE/(identity+'.token')],initial)
    install=PRIVATE/'installation'
    fixture={'run':RUN,'base_url':base,'root':str(ROOT),'binary_directory':str(BIN),'private':str(PRIVATE),'owner_config':str(owner_config),'admin_token':str(install/'admin.token'),'worker_token':str(install/'worker.token'),'reader_token':str(PRIVATE/'reader.token'),'writer_token':str(PRIVATE/'writer.token'),'other_token':str(PRIVATE/'other.token'),'repair_admin_token':str(PRIVATE/'repair-admin.token'),'schedule_admin_token':str(PRIVATE/'schedule-admin.token'),'schedule_recovery_token':str(PRIVATE/'schedule-recovery.token')}
    fixture.update(staging_admin_token=str(PRIVATE/'staging-admin.token'),cas_admin_token=str(PRIVATE/'cas-admin.token'),retention_admin_token=str(PRIVATE/'retention-admin.token'),retention_recovery_token=str(PRIVATE/'retention-recovery.token'),worker_control_request=str(PRIVATE/'worker-control-request.json'),worker_control_reply=str(PRIVATE/'worker-control-reply.json'))
    fixture.update(retention_auto_admin_token=str(PRIVATE/'retention-auto-admin.token'),retention_auto_recovery_token=str(PRIVATE/'retention-auto-recovery.token'))
    fixture.update(hold_admin_token=str(PRIVATE/'hold-admin.token'),hold_recovery_token=str(PRIVATE/'hold-recovery.token'))
    fixture.update(case_admin_token=str(PRIVATE/'case-admin.token'),case_recovery_token=str(PRIVATE/'case-recovery.token'))
    fixture.update(matter_admin_token=str(PRIVATE/'matter-admin.token'),matter_approver_token=str(PRIVATE/'matter-approver.token'),matter_recovery_token=str(PRIVATE/'matter-recovery.token'))
    fixture.update(native_admin_token=str(PRIVATE/'native-admin.token'),native_reader_token=str(PRIVATE/'native-reader.token'),native_writer_token=str(PRIVATE/'native-writer.token'))
    module='go.cratectl.invalid/Owned/retired'
    go_zip=io.BytesIO()
    with zipfile.ZipFile(go_zip,'w',compression=zipfile.ZIP_DEFLATED,allowZip64=False) as archive:
        archive.writestr(module+'@v1.0.0/go.mod','module '+module+'\n\ngo 1.21\n')
        archive.writestr(module+'@v1.0.0/assets/owned.txt','Retained fixture bytes\n')
    fixture.update(go_export_admin_token=str(PRIVATE/'go-export-admin.token'),go_retired_zip=str(private('retired-module.zip',go_zip.getvalue())))
    nuspec=b'<package><metadata><id>Cratectl.Console.Proof</id><version>1.0.0</version><authors>cratectl fixture</authors><description>Owned inert NuGet browser package</description></metadata></package>'
    nupkg=io.BytesIO()
    with zipfile.ZipFile(nupkg,'w',compression=zipfile.ZIP_DEFLATED,allowZip64=False)as archive:
        for name,value in [('Cratectl.Console.Proof.nuspec',nuspec),('content/owned.txt',b'Owned inert NuGet browser payload.\n')]:
            info=zipfile.ZipInfo(name,(2026,1,1,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED;info.external_attr=0o100644<<16;archive.writestr(info,value)
    fixture.update(nuget_admin_token=str(PRIVATE/'nuget-admin.token'),nuget_reader_token=str(PRIVATE/'nuget-reader.token'),nuget_package=str(private('nuget-owned.nupkg',nupkg.getvalue())),nuget_nuspec=str(private('nuget-owned.nuspec',nuspec)))
    # A second owned package exercises real catalog batch cursors in the browser.
    second_nuspec=nuspec.replace(b'Cratectl.Console.Proof',b'Cratectl.Console.Second')
    second_nupkg=io.BytesIO()
    with zipfile.ZipFile(second_nupkg,'w',compression=zipfile.ZIP_DEFLATED,allowZip64=False)as archive:
        for name,value in [('Cratectl.Console.Second.nuspec',second_nuspec),('content/owned.txt',b'Owned inert NuGet browser payload.\n')]:
            info=zipfile.ZipInfo(name,(2026,1,1,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED;info.external_attr=0o100644<<16;archive.writestr(info,value)
    fixture.update(nuget_second_package=str(private('nuget-second.nupkg',second_nupkg.getvalue())))
    # An owned inert Helm chart archive, packaged like helm package: one root
    # directory, deterministic metadata and no executable content.
    chart=io.BytesIO()
    with gzip.GzipFile(fileobj=chart,mode='wb',mtime=0)as compressed,tarfile.open(fileobj=compressed,mode='w',format=tarfile.PAX_FORMAT)as archive:
        for name,value in [('console-chart/Chart.yaml',b'apiVersion: v2\nname: console-chart\nversion: 1.0.0\nappVersion: "1.0.0"\ndescription: Owned inert console chart\ntype: application\n'),('console-chart/values.yaml',b'replicas: 1\n'),('console-chart/templates/configmap.yaml',b'apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Release.Name }}\n')]:
            info=tarfile.TarInfo(name);info.size=len(value);info.mode=0o644;info.mtime=1767225600;archive.addfile(info,io.BytesIO(value))
    fixture.update(helm_admin_token=str(PRIVATE/'helm-admin.token'),helm_reader_token=str(PRIVATE/'helm-reader.token'),helm_chart=str(private('console-chart-1.0.0.tgz',chart.getvalue())))
    fixture.update(credential_admin_token=str(PRIVATE/'credential-admin.token'),credential_target_token=str(PRIVATE/'credential-target.token'),credential_grace_token=str(PRIVATE/'credential-grace.token'))
    # Sessions as sign-in records them. No identity provider runs here, so the
    # owner inserts what the sign-in functions would; only hashes reach psql.
    rows=[]
    for actor,source in [('session-dana','oidc'),('session-lee','passkey')]:
        value=secrets.token_urlsafe(48);fixture[actor.replace('-','_')+'_token']=str(private(actor+'.token',value.encode()))
        rows.append(f"('{hashlib.sha256(value.encode()).hexdigest()}','console-a','{actor}','reader',clock_timestamp()+interval '1 hour','{source}','{source} owned-subject')")
    command([ROOT/'.cache/postgresql-16.15-install/bin/psql','-X','-v','ON_ERROR_STOP=1','-At','-c','INSERT INTO cratectl_private.tokens(hash,tenant,actor,role,expires_at,created_by,description) VALUES '+','.join(rows)],dict(pgenv,PGDATABASE=database))
    # The operator journey needs a blank console-a, whatever order the files run
    # in, so the gallery journeys publish in a tenant of their own.
    fixture.update(gallery_admin_token=str(PRIVATE/'gallery-admin.token'),views_admin_token=str(PRIVATE/'views-admin.token'))
    if args.workflow in ('agent-plugins','all'):
        plugin=io.BytesIO()
        with zipfile.ZipFile(plugin,'w',compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr('.claude-plugin/plugin.json',json.dumps({'name':'notes','version':'1.10.0','description':'Inert documentation'}))
            archive.writestr('README.md','Documentation only')
        fixture['agent_plugin']=str(private('notes-1.10.0.zip',plugin.getvalue()))
    if args.workflow in ('vsix','all'):
        extension=io.BytesIO()
        with zipfile.ZipFile(extension,'w',compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr('[Content_Types].xml','<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension=".json" ContentType="application/json"/><Default Extension=".vsixmanifest" ContentType="text/xml"/></Types>')
            archive.writestr('extension.vsixmanifest','''<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011">
              <Metadata><Identity Publisher="cratectl" Id="helpers" Version="1.10.0"/><Properties><Property Id="Microsoft.VisualStudio.Code.Engine" Value="^1.75.0"/></Properties></Metadata>
              <Installation><InstallationTarget Id="Microsoft.VisualStudio.Code"/></Installation>
              <Assets><Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json"/></Assets></PackageManifest>''')
            archive.writestr('extension/package.json',json.dumps({'publisher':'cratectl','name':'helpers','version':'1.10.0','engines':{'vscode':'^1.75.0'}}))
        fixture['extension_vsix']=str(private('helpers.vsix',extension.getvalue()))
    if args.workflow in ('jetbrains','all'):
        plugin=io.BytesIO()
        with zipfile.ZipFile(plugin,'w',compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr('META-INF/plugin.xml','<idea-plugin><id>dev.example.editor</id><name>Owned editor</name><version>1.10</version><idea-version since-build="241"/></idea-plugin>')
            archive.writestr('fixture.txt','Owned inert plugin resource')
        fixture['jetbrains_jar']=str(private('editor.jar',plugin.getvalue()))
    fixture_path=private('browser-fixture.json',fixture)
    token=(install/'admin.token').read_text().strip()
    private('npmrc',f'registry={base}/npm/web-packages/\n//127.0.0.1:38443/npm/web-packages/:_authToken={token}\n'.encode())
    package=PRIVATE/'npm-package';package.mkdir();(package/'package.json').write_text(json.dumps({'name':'cratectl-console-proof','version':'1.0.0','main':'index.js','description':'Owned console native-client fixture','license':'MIT'}));(package/'index.js').write_text('module.exports=42;\n')
    start('registry',[BIN/'cratectld','serve','--config',receipt['runtime_config'],'--dev-loopback-http','--public-url',base])
    for _ in range(150):
        if processes['registry'].poll()is not None:raise AssertionError('owned registry exited')
        try:
            with urllib.request.urlopen(base+'/health/ready',timeout=1)as r:
                if r.status==200:break
        except Exception:time.sleep(.05)
    else:raise AssertionError('owned console readiness timeout')
    check('packaged console shell is public and contains no tenant credential',token.encode()not in urllib.request.urlopen(base+'/console/').read())
    worker_command=[BIN/'cratectld','worker','--config',receipt['runtime_config'],'--poll','50ms']
    start('worker',worker_command)
    if args.serve:
        print('Owned console fixture ready: '+str(fixture_path),flush=True)
        while all(p.poll()is None for p in processes.values()):worker_control();time.sleep(.05)
        raise AssertionError('owned process exited during UI review')
    browser_env=dict(runtime_env,CRATECTL_CONSOLE_FIXTURE_JSON=str(fixture_path),PLAYWRIGHT_BROWSERS_PATH=str(ROOT/'.cache/playwright-browsers'),CRATECTL_CONSOLE_BROWSER=args.browser,PLAYWRIGHT_JSON_OUTPUT_NAME=str(PRIVATE/'browser-results.json'))
    # The full suite runs in order, in batches that a slow browser finishes within
    # the owned client bound. The reclamation journeys inventory everything that
    # earlier workflows stored, so they come last. The journey through every view and
    # dialog with the keyboard takes minutes by itself.
    reclaim = [CONSOLE_FOCUSED_SPECS[key] for key in ('staging-reclaim', 'cas-reclaim')]
    specs = [path.name for path in sorted((ROOT/'web/tests').glob('*.spec.mjs')) if path.name not in reclaim and path.name != 'accessibility-use.spec.mjs']
    batches=[['tests/'+name for name in names] for names in [['accessibility-use.spec.mjs'],*(specs[at:at+6] for at in range(0,len(specs),6)),reclaim]] if args.workflow=='all' else [[CONSOLE_FOCUSED_SPECS[args.workflow]]]
    report={'stats':{key:0 for key in ['expected','unexpected','skipped','flaky']}}
    for n,batch in enumerate(batches):
        output=PRIVATE/f'browser-results-{n}.json'
        command([ROOT/'web/node_modules/.bin/playwright','test','--config',ROOT/'web/playwright.config.mjs',*batch],dict(browser_env,PLAYWRIGHT_JSON_OUTPUT_NAME=str(output),CRATECTL_CONSOLE_OUTPUT=str(PRIVATE/f'browser-output-{n}')))
        stats=json.loads(output.read_text())['stats']
        for key in report['stats']:report['stats'][key]+=stats[key]
    (PRIVATE/'browser-results.json').write_text(json.dumps(report)+'\n');result['browser_stats']=report['stats'];check('selected real-browser workflows passed without skips or flaky results',report['stats']['unexpected']==0 and report['stats']['skipped']==0 and report['stats']['flaky']==0 and report['stats']['expected']==(CONSOLE_TEST_COUNT if args.workflow=='all' else 1))
    proofs=[(args.workflow.replace('-','_')+'_browser',args.workflow+'-browser-proof.json')] if args.workflow!='all' else [
        ('credentials_browser','credentials-browser-proof.json'),
        ('jetbrains_browser','jetbrains-browser-proof.json'),
        ('agent_plugins_browser','agent-plugins-browser-proof.json'),
        ('vsix_browser','vsix-browser-proof.json'),
        ('go_export_browser','go-export-browser-proof.json'),
        ('go_retired_export_browser','go-retired-export-browser-proof.json'),
        ('journal_export_browser','journal-export-browser-proof.json'),
        ('go_checksum_browser','go-checksum-browser-proof.json'),
        ('go_checksum_legacy_browser','go-checksum-legacy-browser-proof.json'),
        ('nuget_browser','nuget-browser-proof.json'),('helm_browser','helm-browser-proof.json'),('staging_reclaim_browser','staging-reclaim-browser-proof.json'),('cas_reclaim_browser','cas-reclaim-browser-proof.json'),('native_lifecycle_browser','native-lifecycle-browser-proof.json'),('hold_matters_browser','hold-matters-browser-proof.json'),
        ('hold_cases_browser','hold-cases-browser-proof.json'),('hold_browser','hold-browser-proof.json'),
        ('retention_schedule_browser','retention-schedule-browser-proof.json'),('retention_browser','retention-browser-proof.json'),
        ('schedule_browser','schedule-browser-proof.json'),('repair_browser','repair-browser-proof.json'),
        ('source_configuration_browser','source-configuration-browser-proof.json'),('lifecycle_browser','lifecycle-browser-proof.json'),
        ('accessibility_views_browser','accessibility-views-browser-proof.json'),('accessibility_dialogs_browser','accessibility-dialogs-browser-proof.json'),
        ('schema_browser','schema-browser-proof.json'),('pagination_browser','pagination-browser-proof.json'),('browser','browser-proof.json')]
    for key,filename in proofs:
        proof=json.loads((PRIVATE/filename).read_text());result[key]=proof;checks.extend(proof['checks'])
    result['browser_stats']=report['stats'];result['database']=database;result['worker_controls']=worker_controls
    if args.workflow=='all':
        runtime_config=json.loads(Path(receipt['runtime_config']).read_text());key_file=Path(runtime_config['pagination_key_file']);key_bytes=key_file.read_bytes()
        check('pagination key is a private durable file outside the artifact root',key_file.stat().st_mode&0o077==0 and key_file.parent==install)
        def list_request(cursor=''):
            request=urllib.request.Request(base+'/api/v1/repositories?limit=1'+('&cursor='+urllib.parse.quote(cursor)if cursor else''),headers={'Authorization':'Bearer '+(PRIVATE/'other.token').read_text().strip()})
            with urllib.request.urlopen(request,timeout=10)as response:return json.loads(response.read())
        first=list_request();check('native management first page has a continuation beyond the page bound',bool(first['next'])and len(first['items'])==1)
        stop('registry');start('registry',[BIN/'cratectld','serve','--config',receipt['runtime_config'],'--dev-loopback-http','--public-url',base])
        for _ in range(150):
            try:
                with urllib.request.urlopen(base+'/health/ready',timeout=1)as response:
                    if response.status==200:break
            except Exception:time.sleep(.05)
        else:raise AssertionError('restarted registry readiness timeout')
        second=list_request(first['next']);check('actual registry restart preserves key and accepts the earlier opaque cursor',key_file.read_bytes()==key_bytes and len(second['items'])==1 and second['items'][0]['name']!=first['items'][0]['name'])
    # A clean build adds one check of its own.
    if args.workflow=='all'and len(checks)!=reviewed_check_count('CONSOLE_CHECKS')-(not args.require_clean_build):raise AssertionError(f'{len(checks)} checks passed; review CONSOLE_CHECKS in scripts/ci/campaign_reports.py')
    result['status']='passed'
except KeyboardInterrupt:
    result['status']='manual-review-stopped'if args.serve else'failed'
except BaseException as e:result['status']='failed';result['failure']=type(e).__name__+': '+str(e)
finally:
    for name in list(processes):stop(name)
    # Keep counts from a failed browser process too. Its nonzero exit prevents
    # the success-path report reader above from running.
    # Batched runs sum each batch report that was written.
    browser_reports=[PRIVATE/'browser-results.json']if(PRIVATE/'browser-results.json').is_file()else sorted(PRIVATE.glob('browser-results-*.json'))
    totals={key:0 for key in ['expected','unexpected','skipped','flaky']}
    for browser_report in browser_reports:
        if browser_report.stat().st_size>16<<20:continue
        try:
            browser_data=json.loads(browser_report.read_text());stats=browser_data.get('stats',{})if isinstance(browser_data,dict)else{}
            if isinstance(stats,dict)and all(type(stats.get(key))is int and 0<=stats[key]<=10000 for key in totals):
                for key in totals:totals[key]+=stats[key]
                result['browser_stats']=dict(totals)
        except(ValueError,OSError):pass
    target=ROOT/'evidence'/datetime.datetime.now(datetime.timezone.utc).date().isoformat();target.mkdir(parents=True,exist_ok=True);path=target/('console-'+RUN+'.json');path.write_text(json.dumps(result,indent=2)+'\n')
    print(result['status'].upper()+': '+str(len(checks))+' assertions; real operator console'+(''if args.browser=='chromium'else' in '+args.browser)+'; '+str(path))
if result['status']=='failed':raise SystemExit(result.get('failure','browser workflow failed'))
