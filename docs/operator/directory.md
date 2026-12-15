# Directory (LDAP) sign-in

A tenant can let its directory users sign in to native clients with their
directory passwords. An administrator configures one directory:

```sh
curl --header @/private/admin.header --request PUT --data @directory.json \
  https://cratectl.example.test/api/v1/directory
```

```json
{"enabled": true, "config": {
 "url": "ldaps://directory.example.test",
 "user_dn_template": "uid={user},ou=people,dc=acme,dc=test",
 "group_base_dn": "ou=groups,dc=acme,dc=test",
 "group_filter": "(&(objectClass=groupOfNames)(member={dn}))",
 "role_mappings": {"cn=artifact-writers,ou=groups,dc=acme,dc=test": "writer",
                   "cn=artifact-readers,ou=groups,dc=acme,dc=test": "reader"},
 "ca_pem": "-----BEGIN CERTIFICATE-----\n..."}}
```

Connections use `ldaps://`, `ldap://` with StartTLS, or a local
`ldapi:///socket/path`. Users sign in with HTTP Basic credentials named
`USER@TENANT` and their directory password, for example in pip's index URL or
twine's `-u`. cratectl binds as the user, finds the groups whose
`group_filter` matches the user's DN, and grants the most privileged mapped
role. Users in no mapped group are refused. User names must be lowercase
cratectl actor names, so they cannot alter the DN or filter.

Successful sign-ins are cached for one minute under a digest of the
credentials and journaled as `identity.directory.login`; passwords are never
stored or logged. Ten failures within five minutes block that user for the
rest of the window. Disabling or changing the directory ends cached sessions
at once. Repository grants apply to directory users by name like any actor.
