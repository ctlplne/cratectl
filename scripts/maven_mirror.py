# SPDX-License-Identifier: BUSL-1.1
"""Point stock Maven at a mirror of Maven Central for its own plugins.

Central answers shared CI runners with HTTP 429. CI names Google's mirror in
CRATECTL_MAVEN_CENTRAL_MIRROR, as the integration journeys use it. Only the
repository Maven calls central is mirrored; cratectl's are reached directly.
The mirror's id does not begin with cratectl, because the conformance suite
reads "from cratectl" in Maven's output as traffic with the registry."""
import html
import os
import pathlib
import urllib.parse


def maven_mirror_arguments(directory):
    """Global-settings arguments for the mirror, or none when it is unset."""
    mirror = os.environ.get('CRATECTL_MAVEN_CENTRAL_MIRROR', '')
    if not mirror:
        return []
    url = urllib.parse.urlsplit(mirror)
    if url.scheme != 'https' or not url.hostname or url.username or url.query or url.fragment or not url.path.endswith('/'):
        raise ValueError('CRATECTL_MAVEN_CENTRAL_MIRROR must be an https URL ending in /')
    settings = pathlib.Path(directory) / 'maven-central-mirror.xml'
    settings.write_text('<settings><mirrors><mirror><id>central-mirror</id><mirrorOf>central</mirrorOf><url>'
                        + html.escape(mirror) + '</url></mirror></mirrors></settings>')
    return ['-gs', str(settings)]
