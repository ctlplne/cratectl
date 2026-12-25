# Run cratectl as system services

This is the installation of one Linux machine with systemd: the server and the worker run
as two services under an account of their own. You need PostgreSQL 16, an empty database
with the two roles of the [native installation](native-install.md), and the two programs of a
[checked archive](linux-candidate.md). The files are in [`deploy/systemd`](../../deploy/systemd).

## Install

Keep each version in a folder of its own. `current` says which one runs.

```sh
sudo install -d -m 0755 /usr/local/lib/cratectl/1.0.0
sudo install -m 0755 cratectl cratectld /usr/local/lib/cratectl/1.0.0
sudo ln -sfn 1.0.0 /usr/local/lib/cratectl/current
sudo install -D -m 0644 deploy/systemd/cratectl.sysusers /etc/sysusers.d/cratectl.conf
sudo install -m 0644 deploy/systemd/cratectld.service deploy/systemd/cratectld-worker.service /etc/systemd/system
sudo systemd-sysusers
sudo install -d -m 0700 -o cratectl -g cratectl /var/lib/cratectl
sudo systemctl daemon-reload
```

Create the installation as that account. It reads the two database addresses from the
environment, so take them from a private file and not from the command line:

```sh
sudo -u cratectl --preserve-env=CRATECTL_OWNER_DSN,CRATECTL_DSN \
  /usr/local/lib/cratectl/current/cratectld init --directory /var/lib/cratectl/installation --tenant my-team
sudo systemctl enable --now cratectld cratectld-worker
```

The services need only the restricted database account, which `init` wrote to
`/var/lib/cratectl/installation/runtime.json`. The owner's address is not kept.

## Serve the network

`init` makes a certificate for `localhost`. For other machines give the server its public
address and a certificate of your own authority, in `/etc/cratectl/serve.env`:

```
CRATECTL_SERVE_FLAGS=--listen 0.0.0.0:8443 --public-url https://cratectl.example.test --tls-cert /etc/cratectl/tls.crt --tls-key /etc/cratectl/tls.key
```

The account `cratectl` must be able to read the key and nobody else. `CRATECTL_WORKER_FLAGS`
in `/etc/cratectl/worker.env` does the same for the worker, for example for `--notifications` or
`--replication`. Both need `--object-store-config` if a [bucket](object-store.md) holds the files.

A port below 1024 needs one capability. Write it with `sudo systemctl edit cratectld`:

```
[Service]
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
PrivateUsers=no
```

## What the services may do

They write to `/var/lib/cratectl` and nowhere else, hold no capabilities, and see no other
processes, devices or home folders. If you keep files elsewhere, for example `--objects` on a
disk of its own, add `ReadWritePaths=/srv/packages` in the same way.

systemd starts a service again when it ends, for as long as it takes, so it does not matter
which comes first after a restart of the machine, cratectl or its database.

```sh
systemctl status cratectld cratectld-worker
journalctl --unit cratectld --follow
```

## Upgrade, and go back

Take a [backup](live-recovery.md). Put the new version beside the old one, look at what it
would change in the database, and change it:

```sh
sudo -u cratectl --preserve-env=CRATECTL_OWNER_DSN /usr/local/lib/cratectl/1.1.0/cratectld migrate --plan
sudo ln -sfn 1.1.0 /usr/local/lib/cratectl/current
sudo -u cratectl --preserve-env=CRATECTL_OWNER_DSN /usr/local/lib/cratectl/current/cratectld migrate
sudo systemctl restart cratectld cratectld-worker
```

If the plan names no pending version, you can go back by pointing `current` at the old folder
and restarting. The old version then also serves what the new one stored. After a change of
the database an older program refuses to start, and only the backup leads back.

`scripts/conformance_service.py` runs all of this on a disposable machine.
