# Ansible collection repositories

A hosted repository with `format: ansible` serves Ansible collections to the
stock `ansible-galaxy` client at `/ansible/REPOSITORY/`.

```json
{"name": "playbooks", "format": "ansible", "mode": "hosted", "require_review": false}
```

## Configure the client

Put the server in a private `ansible.cfg`:

```ini
[galaxy]
server_list = cratectl

[galaxy_server.cratectl]
url = https://cratectl.example.test/ansible/playbooks/
token = TOKEN
```

The client sends the token as `Authorization: Token TOKEN`. Keep the file
private, or set `ANSIBLE_GALAXY_SERVER_CRATECTL_TOKEN` instead.

## Publish

Use a writer token:

```bash
ansible-galaxy collection build
ansible-galaxy collection publish demo-words-1.0.0.tar.gz
```

## Install and download

Use a reader token:

```bash
ansible-galaxy collection install demo.greeter
ansible-galaxy collection install 'demo.words:==1.0.0'
ansible-galaxy collection download demo.words:1.0.0
```

Dependencies resolve against the same repository.

## Behaviour

- cratectl never runs collection content. It checks that `FILES.json`
  matches `MANIFEST.json`, lists every member, and gives each file's
  SHA-256. Members must be files, directories or contained relative
  symlinks.
- A version never changes. Publishing identical bytes again succeeds.
  Different bytes for a published version are refused (409); tampered or
  unbuilt artifacts are refused (422); a wrong `sha256` field gets 400.
- Approve, deny, delete and restore versions with the decision and lifecycle
  APIs at paths like `collections/demo-words-1.0.0.tar.gz`. Withdrawn
  versions disappear from resolution.
- Limits: 128 MiB per artifact, 512 MiB expanded, 20,000 members, 4 MiB
  manifests, 100 dependencies, and the native version limit of versions per
  collection.
- Roles, proxies, groups, signatures and deprecation are not implemented.
