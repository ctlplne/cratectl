# 0260. Files and builds from JFrog's client

Status: accepted.

## Problem

Builds are recorded as documents in the common build-info form, but no CI tool
sent them to cratectl by itself. Teams that come from Artifactory already have
such a tool. The JFrog CLI uploads and downloads files, notes them as outputs and
dependencies of a build, adds what Git and the environment say, and publishes the
document. JFrog's plugins and actions for CI systems run the same client.

## Decision

1. Generic and Maven repositories also answer below `/artifactory/REPOSITORY/`, the
   address of that client. An upload there is the same publication as below
   `/r/`, with the same rules for writers, quotas, holds and properties.
2. `PUT /artifactory/api/build` records the document that the client publishes. The
   client leaves the SHA-256 out for a file that it downloaded and names it by its
   file name, SHA-1 and MD5. cratectl looks for that file among the generic and Maven
   files that the caller can read. It refuses the build if no file fits, or if two
   different files do. It never records a dependency that it cannot name by SHA-256.
3. For that search, and because the client compares files by them, SHA-1 and MD5
   are kept with files that arrive at these addresses, and computed for others.
   They decide nothing else.
4. The same build sent again is accepted, because the client repeats a request
   whose answer it lost. Another build under a number that is taken is refused.
5. The client first asks whether the server has a file already, with a request that
   has no content. The answer is always no, also below `/r/`. Before, such a request
   would have stored an empty file.
6. The client's question before a download is answered for one exact file. Patterns,
   properties and builds cannot be searched with it. Uploads that ask the server to
   unpack an archive are refused, since the archive would be stored as one file.

## Consequences

- Uploads, downloads and builds of generic and Maven files need no other tool
  than the one that such a team has.
- Its commands for package managers (`jf npm`, `jf docker` and so on) are not
  covered. Point each package manager at its own cratectl address instead, and
  record its build with a document of its own.
- Finding a dependency by name reads the names of all generic and Maven files of the
  tenant. A build is refused if more than 256 files have the names of its downloads,
  or if more than 4 GiB would have to be read to tell them apart.
