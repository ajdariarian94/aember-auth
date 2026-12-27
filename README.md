# aember-auth

The identity of an [aember](https://github.com/ajdariarian94/aember) device
([website](https://ajdariarian94.github.io/aember-website/)) towards an
[aember-fleet](https://github.com/ajdariarian94/aember-fleet) server, in a
small container (~2.7 MB).

- On its first start it makes an Ed25519 device key that never leaves the
  container, and enrolls once: with a join token from the fleet admin, or
  without one, and then it waits until an admin claims it by the code it
  shows (`XXXX-XXXX`, from its key: `aember-fleet claim <code>`).
- It logs in by signing a server challenge and keeps a short-lived token.
- Other services reach the fleet server through its socket
  `/run/aember-auth/auth.sock` (one JSON line per connection) and never see
  the key, a token or TLS (mbedTLS, the server checked against the fleet's
  CA).

## On a device

The board's overlay in aember needs `etc/aember/auth/auth.json` and the
fleet's CA certificate (`etc/aember/auth/ca.pem`, the fleet's
`data/tls/ca.crt`):

```json
{
  "server": "https://fleet.example:8443",
  "ca": "/etc/aember-auth/ca.pem",
  "name": "kitchen-display"
}
```

Without `join_token` (the usual case: the server is in the image, every
device the same) the device enrolls unclaimed and asks every 15 s until an
admin claims it; its claim code is in the socket's status (an app such as
aember-clock shows it). `"join_token": "<from aember-fleet join-token>"`
enrolls it straight into the token's group (factory batches).

## Build

In the dev container:

```bash
git submodule update --init
aember-cli/run.py all -a x64-poky-linux          # SDK, build, pack → build/aember-out/
aember-cli/run.py install -a x64-poky-linux ../aember
aember-cli/run.py test
```

Releases: push a `v*` tag; CI publishes signed packages for every target.
The socket protocol, `connect` for QEMU and the rest:
[AGENTS.md](AGENTS.md).

## License

See [LICENSE](LICENSE).
