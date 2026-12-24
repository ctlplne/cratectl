# SPDX-License-Identifier: MPL-2.0
"""Maven artifacts, with Apache Maven. Maven fetches its own plugins from Maven
Central, so this format needs access to it, or to the mirror that
CRATECTL_MAVEN_CENTRAL_MIRROR names."""
import html
import os
from pathlib import Path
import shutil

NAME = FORMAT = 'maven'
CLIENTS = [('mvn', ['mvn', '--version']), ('java', ['java', '-version'])]
GROUP = 'dev.cratectl.conformance'
_tools = {}


def package(name):
    return name


def _pom(name, version, rest=''):
    return ('<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><groupId>%s</groupId><artifactId>%s</artifactId>'
            '<version>%s</version>%s</project>' % (GROUP, name, version, rest))


def _trust(session):
    """A copy of Java's certificate store that trusts the installation as well."""
    if not session.ca_file:
        return ''
    if 'store' not in _tools:
        java = Path(os.environ.get('JAVA_HOME') or Path(shutil.which('keytool')).resolve().parents[1])
        store = session.root / 'cacerts'
        shutil.copyfile(java / 'lib/security/cacerts', store)
        store.chmod(0o600)
        session.run([session.client('keytool'), '-importcert', '-noprompt', '-alias', 'cratectl-conformance', '-keystore', store, '-storepass', 'changeit', '-file', session.ca_file], session.directory())
        _tools['store'] = store
    return ' -Djavax.net.ssl.trustStore=%s -Djavax.net.ssl.trustStorePassword=changeit' % _tools['store']


def _maven(session, token, at, goal, *arguments):
    mirror = os.environ.get('CRATECTL_MAVEN_CENTRAL_MIRROR', '')
    mirrors = '<mirrors><mirror><id>central-mirror</id><mirrorOf>central</mirrorOf><url>%s</url></mirror></mirrors>' % html.escape(mirror) if mirror else ''
    (at / 'settings.xml').write_text('<settings>%s<servers><server><id>cratectl</id><username>token</username><password>%s</password></server></servers></settings>' % (mirrors, token))
    local = _tools.setdefault('local', session.root / 'maven')
    # Maven must ask the installation each time, and keep only its own plugins.
    shutil.rmtree(local / GROUP.replace('.', '/'), ignore_errors=True)
    session.run([session.client('mvn'), '-B', '-ntp', '-C', '-s', at / 'settings.xml', '-Dmaven.repo.local=%s' % local, goal, *arguments], at,
                {'MAVEN_OPTS': '-Djava.net.useSystemProxies=false' + _trust(session)})


def publish(session, repository, token, name, version, text):
    at = session.directory()
    (at / 'model.xml').write_text(_pom(name, version))
    (at / 'words.jar').write_text(text)
    _maven(session, token, at, 'org.apache.maven.plugins:maven-deploy-plugin:3.1.4:deploy-file', '-DrepositoryId=cratectl', '-Durl=%s/r/%s/' % (session.url, repository),
           '-DpomFile=%s' % (at / 'model.xml'), '-Dfile=%s' % (at / 'words.jar'))


def fetch(session, repository, token, name, version):
    at = session.directory()
    (at / 'pom.xml').write_text(_pom('consumer', '1.0.0', '<packaging>pom</packaging><repositories><repository><id>cratectl</id><url>%s/r/%s/</url></repository></repositories><dependencies><dependency>'
                                     '<groupId>%s</groupId><artifactId>%s</artifactId><version>%s</version></dependency></dependencies>' % (session.url, repository, GROUP, name, version)))
    _maven(session, token, at, 'org.apache.maven.plugins:maven-dependency-plugin:3.8.1:copy-dependencies', '-DoutputDirectory=%s' % (at / 'got'))
    return (at / 'got' / ('%s-%s.jar' % (name, version))).read_text()


def governs(path, name, version):
    return path.endswith('/%s-%s.jar' % (name, version))
