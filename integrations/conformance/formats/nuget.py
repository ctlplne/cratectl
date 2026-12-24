# SPDX-License-Identifier: MPL-2.0
"""NuGet packages, with the dotnet SDK."""
import sys
import zipfile

from conformance import NotApplicable

NAME = FORMAT = 'nuget'
CLIENTS = [('dotnet', ['dotnet', '--version'])]


def requires(session):
    if session.ca_file and sys.platform == 'darwin':
        raise NotApplicable('dotnet on macOS trusts only authorities in the system keychain; add it there and leave out --ca-file')


def package(name):
    return 'Cratectl.Conformance.' + name


def _dotnet(session, repository, token, at, *arguments):
    (at / 'NuGet.Config').write_text(
        '<?xml version="1.0" encoding="utf-8"?><configuration><packageSources><clear /><add key="cratectl" value="%s/nuget/%s/index.json"%s /></packageSources><packageSourceCredentials><cratectl>'
        '<add key="Username" value="token" /><add key="ClearTextPassword" value="%s" /></cratectl></packageSourceCredentials></configuration>' % (
            session.url, repository, '' if session.secure else ' allowInsecureConnections="true"', token))
    session.run([session.client('dotnet'), *arguments, '--configfile', at / 'NuGet.Config'], at, {
        'DOTNET_CLI_HOME': session.root / 'dotnet', 'DOTNET_CLI_TELEMETRY_OPTOUT': 1, 'DOTNET_NOLOGO': 1, 'DOTNET_SKIP_FIRST_TIME_EXPERIENCE': 1, 'NUGET_PACKAGES': at / 'packages',
        'NUGET_HTTP_CACHE_PATH': at / 'http-cache', 'NUGET_API_KEY': token, 'MSBUILDDISABLENODEREUSE': 1, 'DOTNET_CLI_USE_MSBUILD_SERVER': 0, **({'SSL_CERT_FILE': session.ca_file} if session.ca_file else {})})


def publish(session, repository, token, name, version, text):
    at = session.directory()
    file = at / ('%s.%s.nupkg' % (name, version))
    with zipfile.ZipFile(file, 'w') as archive:
        archive.writestr(name + '.nuspec', '<?xml version="1.0" encoding="utf-8"?><package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd"><metadata><id>%s</id><version>%s</version>'
                         '<authors>cratectl conformance</authors><description>cratectl conformance</description></metadata></package>' % (name, version))
        archive.writestr('content/words.txt', text)
    _dotnet(session, repository, token, at, 'nuget', 'push', file, '--source', 'cratectl', '--no-symbols')


def fetch(session, repository, token, name, version):
    at = session.directory()
    (at / 'consumer.csproj').write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>netstandard2.0</TargetFramework><DisableImplicitFrameworkReferences>true</DisableImplicitFrameworkReferences>'
        '<NuGetAudit>false</NuGetAudit></PropertyGroup><ItemGroup><PackageReference Include="%s" Version="[%s]" /></ItemGroup></Project>' % (name, version))
    _dotnet(session, repository, token, at, 'restore', at / 'consumer.csproj', '--no-http-cache', '--force')
    file = at / 'packages' / name.lower() / version / ('%s.%s.nupkg' % (name.lower(), version))
    with zipfile.ZipFile(file) as archive:
        return archive.read('content/words.txt').decode()


def governs(path, name, version):
    return path.endswith('.nupkg') and name.lower() in path.lower() and version in path
